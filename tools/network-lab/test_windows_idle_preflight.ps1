[CmdletBinding()]
param(
    [switch]$Issue135ApplyCheck,
    [string]$Issue135VerifiedTargetOperatorPath,
    [string]$Issue135VerifiedStageRoot,
    [string]$Issue135ExpectedPackageManifestSha256
)

if ($Issue135ApplyCheck) {
    if ([string]::IsNullOrWhiteSpace($Issue135VerifiedTargetOperatorPath) -or
        [string]::IsNullOrWhiteSpace($Issue135VerifiedStageRoot) -or
        $Issue135ExpectedPackageManifestSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'Issue 135 test mode requires the verified operator, stage root, and manifest pin.'
    }
} elseif (-not [string]::IsNullOrWhiteSpace($Issue135VerifiedTargetOperatorPath) -or
    -not [string]::IsNullOrWhiteSpace($Issue135VerifiedStageRoot) -or
    -not [string]::IsNullOrWhiteSpace($Issue135ExpectedPackageManifestSha256)) {
    throw 'Issue 135 verified-stage inputs require the verified-stage Apply test mode.'
}

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows_core_preimage_paths.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_baseline_guard.ps1')
. (Join-Path $PSScriptRoot 'windows_legacy_state_transaction.ps1')
. (Join-Path $PSScriptRoot 'windows_native_waits.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_transaction.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_capture_operator.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_service_state.ps1')

function Assert-PreflightTest([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

$diagnosticChild = [PSCustomObject]@{
    ExitCode = 2
    StdOut = '{"status":"INCOMPLETE","reason":"fresh-observation","result":"UNKNOWN","exitCode":2,"timedOut":false,"childStopped":true,"childExitCode":0,"failureStage":"post-preflight-observation","failureType":"RuntimeException","failureCause":"rule-count","failureLine":123,"path":"SYNTHETIC_PRIVATE_PATH","failureMessage":"SYNTHETIC_PRIVATE_ERROR"}'
    StdErr = 'SYNTHETIC_PRIVATE_STDERR'
}
$diagnostic = Get-CvrIdleOperatorFailureSummary -Child $diagnosticChild
Assert-PreflightTest ($diagnostic -ceq 'status=INCOMPLETE reason=fresh-observation result=UNKNOWN resultExit=2 timedOut=false childStopped=true childExit=0 processExit=2 stderrPresent=true failureStage=post-preflight-observation failureType=RuntimeException failureCause=rule-count failureLine=123') 'Idle operator failure summary must expose only safe stage, type, and line fields.'
Assert-PreflightTest ($diagnostic -notmatch 'SYNTHETIC_PRIVATE') 'Idle operator failure summary must not expose raw output.'
$rollbackDiagnostic = Get-CvrIdleOperatorFailureSummary -Child ([PSCustomObject]@{
    ExitCode = 2
    StdOut = '{"status":"INCOMPLETE","reason":"rollback-state","failureStage":"rollback-service-preimage","failureType":"IOException","failureLine":77,"failureMessage":"SYNTHETIC_PRIVATE_ERROR"}'
    StdErr = ''
})
Assert-PreflightTest ($rollbackDiagnostic -ceq 'status=INCOMPLETE reason=rollback-state result=unknown resultExit=unknown timedOut=unknown childStopped=unknown childExit=unknown processExit=2 stderrPresent=false failureStage=rollback-service-preimage failureType=IOException failureCause=unknown failureLine=77') 'Rollback failure summary must retain only its allowlisted stage, type, and line.'
Assert-PreflightTest ($rollbackDiagnostic -notmatch 'SYNTHETIC_PRIVATE') 'Rollback failure summary must not expose raw error text.'

$aclCodeDiagnostic = Get-CvrIdleOperatorFailureSummary -Child ([PSCustomObject]@{
    ExitCode = 2
    StdOut = '{"failureCause":"acl-read-0x80070005"}'
    StdErr = ''
})
Assert-PreflightTest ($aclCodeDiagnostic -match 'failureCause=acl-read-0x80070005') 'Safe ACL read HRESULT was not retained.'

$aclDetailedDiagnostic = Get-CvrIdleOperatorFailureSummary -Child ([PSCustomObject]@{
    ExitCode = 2
    StdOut = '{"failureCause":"acl-read-PermissionDenied-GetAcl_AccessDenied-0x80070005"}'
    StdErr = ''
})
Assert-PreflightTest ($aclDetailedDiagnostic -match 'failureCause=acl-read-PermissionDenied-GetAcl_AccessDenied-0x80070005') 'Safe ACL category and error ID were not retained.'

$invalidDiagnostic = Get-CvrIdleOperatorFailureSummary -Child ([PSCustomObject]@{
    ExitCode = 2
    StdOut = 'SYNTHETIC_PRIVATE_PATH'
    StdErr = ''
})
Assert-PreflightTest ($invalidDiagnostic -ceq 'status=unknown reason=unknown result=unknown resultExit=unknown timedOut=unknown childStopped=unknown childExit=unknown processExit=2 stderrPresent=false failureStage=unknown failureType=unknown failureCause=unknown failureLine=unknown') 'Invalid child output must have a fixed, redacted diagnostic.'

$unsafeDiagnostic = Get-CvrIdleOperatorFailureSummary -Child ([PSCustomObject]@{
    ExitCode = 2
    StdOut = '{"failureStage":"SYNTHETIC_PRIVATE_PATH","failureType":"SYNTHETIC_PRIVATE_ERROR","failureCause":"SYNTHETIC_PRIVATE_REASON","failureLine":"123"}'
    StdErr = ''
})
Assert-PreflightTest ($unsafeDiagnostic -ceq 'status=unknown reason=unknown result=unknown resultExit=unknown timedOut=unknown childStopped=unknown childExit=unknown processExit=2 stderrPresent=false failureStage=unknown failureType=unknown failureCause=unknown failureLine=unknown') 'Unsafe failure location fields were not redacted.'
Assert-PreflightTest ($unsafeDiagnostic -notmatch 'SYNTHETIC_PRIVATE') 'Unsafe failure location fields exposed private data.'

function New-PreflightTestDirectory([string]$Path) {
    $null = New-Item -ItemType Directory -Path $Path -ErrorAction Stop
    $null = Set-CvrIdleCaptureAcl -Path $Path -Directory
}

function Write-PreflightTestFile([string]$Path, [byte[]]$Bytes, [switch]$Protected) {
    $null = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None).Dispose()
    if ($Protected) { $null = Set-CvrIdleCaptureAcl -Path $Path }
    [IO.File]::WriteAllBytes($Path, $Bytes)
}

function Write-CvrIdleServiceIntentFixture([bool]$CoreShouldBeRunning,[long]$DesiredGeneration = 1) {
    $serviceRoot = Join-Path $env:ProgramData 'clash-verge-service'
    $usersRoot = Join-Path $serviceRoot 'users'
    if (-not (Test-Path -LiteralPath $usersRoot -PathType Container)) { New-PreflightTestDirectory $usersRoot }
    $ownerRoot = Join-Path $usersRoot $script:issue136OwnerKey
    if (-not (Test-Path -LiteralPath $ownerRoot -PathType Container)) { New-PreflightTestDirectory $ownerRoot }
    $activeOwner = [ordered]@{
        owner_key = [string]$script:issue136OwnerKey
        identity = [ordered]@{ Windows = [ordered]@{ sid = [string]$script:issue136OwnerSid } }
        app_data_root = [string]$env:APPDATA
        generation = [long]1
    }
    $desiredState = [ordered]@{
        core_should_be_running = [bool]$CoreShouldBeRunning
        generation = [long]$DesiredGeneration
        updated_at = [long]$DesiredGeneration
    }
    $encoding = [Text.UTF8Encoding]::new($false,$true)
    $activePath = Join-Path $serviceRoot 'active-owner.json'
    $desiredPath = Join-Path $ownerRoot 'desired-state.json'
    $activeBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $activeOwner -Depth 6 -Compress -ErrorAction Stop))
    $desiredBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $desiredState -Depth 6 -Compress -ErrorAction Stop))
    if (Test-Path -LiteralPath $activePath -PathType Leaf) { [IO.File]::WriteAllBytes($activePath,$activeBytes) }
    else { Write-PreflightTestFile -Path $activePath -Bytes $activeBytes -Protected }
    if (Test-Path -LiteralPath $desiredPath -PathType Leaf) { [IO.File]::WriteAllBytes($desiredPath,$desiredBytes) }
    else { Write-PreflightTestFile -Path $desiredPath -Bytes $desiredBytes -Protected }
}

function Get-PreflightTestSnapshot([string[]]$Paths) {
    $snapshot = [ordered]@{}
    foreach ($path in $Paths) {
        $snapshot[$path] = [PSCustomObject]@{
            Sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            Sddl = (Get-Acl -LiteralPath $path -ErrorAction Stop).Sddl
        }
    }
    return $snapshot
}

function Assert-PreflightTestSnapshot($Before, $Paths) {
    $after = Get-PreflightTestSnapshot -Paths $Paths
    foreach ($path in $Paths) {
        if ($Before[$path].Sha256 -cne $after[$path].Sha256 -or $Before[$path].Sddl -cne $after[$path].Sddl) {
            throw 'Read-only Preflight changed a pinned synthetic input.'
        }
    }
}

function Quote-PreflightTestArgument([string]$Value) {
    if ($Value.Contains('"')) { throw 'Unsafe synthetic Preflight argument.' }
    return '"' + $Value + '"'
}

function Invoke-PreflightTestCommand(
    [string]$ScriptPath,
    [string[]]$ScriptArguments,
    [string]$PlanPath,
    [string]$PlanSha256,
    [string]$StageRoot,
    [string]$ManifestSha256,
    [int]$TimeoutSeconds,
    [int]$SyntheticDelaySeconds = 0,
    [ValidateRange(1,45)][int]$HostDeadlineSeconds = 45,
    [switch]$ExpectedHostTimeout,
    [ValidateSet(
        'capture-operator-valid',
        'capture-operator-valid-issue135',
        'capture-operator-issue136-positive',
        'capture-operator-negative',
        'capture-operator-stage-negative',
        'capture-operator-alternate-pin',
        'runtime-probe-loopback-http-bypass-refusal',
        'runtime-probe-positive-explicit-core-binding',
        'runtime-probe-wrong-service-stage-pin',
        'runtime-probe-wrong-http-owner',
        'runtime-probe-wrong-dns-owner',
        'runtime-probe-bounded-dns-timeout',
        'runtime-probe-full-http-deadline',
        'writer-capture-invalid-stage',
        'writer-capture-valid',
        'writer-plan-invalid-stage',
        'writer-plan-valid',
        'preflight-pass',
        'preflight-wrong-plan',
        'preflight-wrong-stage',
        'preflight-child-timeout',
        'preflight-parent-deadline'
    )][string]$CaseName,
    [ValidateSet('Capture', 'Plan')][string]$WriterMode,
    [object]$Request
) {
    if (($WriterMode -and $null -eq $Request) -or (-not $WriterMode -and $null -ne $Request)) {
        throw 'Writer mode and JSON request must be supplied together.'
    }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $callDirectory = $null
    $nativeProcess = $null
    $waitException = $null
    $cleanup = $null
    $cleanupConfirmed = $true
    $cleanupException = $null
    $readinessMilliseconds = 0
    $operationMilliseconds = 0
    $runnerPhase = 'unknown'
    $progressPath = $null
    $childResult = $null
    $runnerFailure = $null
    $requestBytes = $null
    if ($null -ne $Request) {
        $requestJson = ConvertTo-Json -InputObject $Request -Depth 16 -Compress -ErrorAction Stop
        $requestBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($requestJson)
        if ($requestBytes.Length -gt 1048576) { throw 'Synthetic writer request exceeded the input limit.' }
    }

    $targetPath = [IO.Path]::GetFullPath($ScriptPath)
    if (-not (Test-Path -LiteralPath $targetPath -PathType Leaf)) { throw 'Synthetic command target is missing.' }
    $targetItem = Get-Item -LiteralPath $targetPath -Force -ErrorAction Stop
    if (($targetItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Synthetic command target is a reparse point.' }
    $targetSha256 = (Get-FileHash -LiteralPath $targetPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()

    $targetArguments = @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$targetPath)
    if ($null -ne $ScriptArguments) {
        foreach ($argument in $ScriptArguments) { $targetArguments += [string]$argument }
    } elseif ($WriterMode) {
        $targetArguments += @('-Mode',$WriterMode)
    } else {
        $targetArguments += @(
            '-PlanPath',$PlanPath,
            '-ExpectedPlanSha256',$PlanSha256,
            '-ExpectedStageRoot',$StageRoot,
            '-ExpectedPackageManifestSha256',$ManifestSha256,
            '-TimeoutSeconds',[string]$TimeoutSeconds
        )
        if ($SyntheticDelaySeconds -gt 0) { $targetArguments += @('-SyntheticTestDelaySeconds',[string]$SyntheticDelaySeconds) }
    }

    $dispatcherSource = @'
param([Parameter(Mandatory)][string]$EnvelopePath)
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$callDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($EnvelopePath))
$resultPath = Join-Path $callDirectory 'result.json'
$stdoutPath = Join-Path $callDirectory 'stdout.txt'
$stderrPath = Join-Path $callDirectory 'stderr.txt'
$progressPath = Join-Path $callDirectory 'phase.txt'
$phase = 'runner-start'
$process = $null
$childStarted = $false
$stdout = ''
$stderr = ''
$result = $null
function Set-PreflightRunnerPhase([string]$Value) {
    if ($Value -notin @('runner-start','envelope-read','target-identity','process-start','stdin-write','child-wait','output-drain','result-write')) {
        throw 'Runner phase is invalid.'
    }
    $script:phase = $Value
    [IO.File]::WriteAllText($progressPath,$Value,[Text.Encoding]::ASCII)
}
try {
    Set-PreflightRunnerPhase 'envelope-read'
    if (-not (Test-Path -LiteralPath $EnvelopePath -PathType Leaf) -or
        (Get-Item -LiteralPath $EnvelopePath -Force -ErrorAction Stop).Length -gt 2097152) { throw 'Runner request is absent or too large.' }
    $envelope = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($EnvelopePath,$utf8)) -ErrorAction Stop
    if ($envelope.schemaVersion -ne 1 -or
        [string]$envelope.callDirectory -cne $callDirectory -or
        [string]$envelope.targetPath -notmatch '^[A-Za-z]:\\' -or
        [string]$envelope.targetSha256 -notmatch '^[0-9a-f]{64}$' -or
        [string]$envelope.powerShellPath -notmatch '^[A-Za-z]:\\' -or
        [string]$envelope.powerShellSha256 -notmatch '^[0-9a-f]{64}$') { throw 'Runner request schema is invalid.' }
    Set-PreflightRunnerPhase 'target-identity'
    $target = Get-Item -LiteralPath ([string]$envelope.targetPath) -Force -ErrorAction Stop
    $powershell = Get-Item -LiteralPath ([string]$envelope.powerShellPath) -Force -ErrorAction Stop
    if (($target.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        ($powershell.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        (Get-FileHash -LiteralPath $target.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne [string]$envelope.targetSha256 -or
        (Get-FileHash -LiteralPath $powershell.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne [string]$envelope.powerShellSha256) {
        throw 'Runner target identity changed.'
    }
    $argumentList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($value in @($envelope.targetArguments)) {
        $argument = [string]$value
        if ($argument.Contains('"')) { throw 'Runner argument is malformed.' }
        $argumentList.Add('"' + $argument + '"')
    }
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $powershell.FullName
    $startInfo.Arguments = [string]::Join(' ',$argumentList.ToArray())
    $startInfo.WorkingDirectory = [IO.Path]::GetTempPath()
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = ($null -ne $envelope.requestBase64)
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = $utf8
    $startInfo.StandardErrorEncoding = $utf8
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    Set-PreflightRunnerPhase 'process-start'
    if (-not $process.Start()) { throw 'Target process did not start.' }
    $childStarted = $true
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if ($null -ne $envelope.requestBase64) {
        Set-PreflightRunnerPhase 'stdin-write'
        $requestBytes = [Convert]::FromBase64String([string]$envelope.requestBase64)
        if ($requestBytes.Length -gt 1048576) { throw 'Runner input exceeded its limit.' }
        $process.StandardInput.BaseStream.Write($requestBytes,0,$requestBytes.Length)
        $process.StandardInput.Flush()
        $process.StandardInput.Close()
    }
    Set-PreflightRunnerPhase 'child-wait'
    # The shared outer job bounds this wait and proves closure for the entire child tree.
    $process.WaitForExit()
    Set-PreflightRunnerPhase 'output-drain'
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    if ($stdout.Length -gt 4096 -or $stderr.Length -gt 4096) { throw 'Target output exceeded its limit.' }
    [IO.File]::WriteAllText($stdoutPath,$stdout,$utf8)
    [IO.File]::WriteAllText($stderrPath,$stderr,$utf8)
    $result = [ordered]@{
        schemaVersion = 1
        completed = $true
        phase = 'output-drain'
        failureType = 'none'
        failureLine = 0
        exitCode = [int]$process.ExitCode
        stdoutLength = [int]$stdout.Length
        stderrLength = [int]$stderr.Length
    }
} catch {
    $failureType = $_.Exception.GetType().Name
    if ($failureType -notmatch '^[A-Za-z][A-Za-z0-9.]{0,63}$') { $failureType = 'unknown' }
    $failureLine = 0
    if ($_.InvocationInfo.ScriptLineNumber -is [int] -and $_.InvocationInfo.ScriptLineNumber -gt 0) { $failureLine = [int]$_.InvocationInfo.ScriptLineNumber }
    $safePhase = if ($phase -in @('runner-start','envelope-read','target-identity','process-start','stdin-write','child-wait','output-drain','result-write')) { [string]$phase } else { 'runner-start' }
    $result = [ordered]@{
        schemaVersion = 1
        completed = $false
        phase = $safePhase
        failureType = $failureType
        failureLine = $failureLine
        exitCode = $null
        stdoutLength = 0
        stderrLength = 0
    }
} finally {
    if ($process) { $process.Dispose() }
}
Set-PreflightRunnerPhase 'result-write'
[IO.File]::WriteAllText($resultPath,(ConvertTo-Json -InputObject $result -Depth 5 -Compress -ErrorAction Stop),$utf8)
exit 0
'@

    try {
        if (-not (Test-Path -LiteralPath $script:fixtureRoot -PathType Container)) { throw 'Synthetic runner root is unavailable.' }
        $fixtureRootFull = [IO.Path]::GetFullPath($script:fixtureRoot)
        $callDirectory = Join-Path $fixtureRootFull ('preflight-command-' + [Guid]::NewGuid().ToString('N'))
        New-PreflightTestDirectory $callDirectory
        $dispatcherPath = Join-Path $callDirectory 'dispatcher.ps1'
        $envelopePath = Join-Path $callDirectory 'request.json'
        $stdoutPath = Join-Path $callDirectory 'stdout.txt'
        $stderrPath = Join-Path $callDirectory 'stderr.txt'
        $resultPath = Join-Path $callDirectory 'result.json'
        $progressPath = Join-Path $callDirectory 'phase.txt'
        Write-PreflightTestFile -Path $dispatcherPath -Bytes ([Text.UTF8Encoding]::new($false,$true).GetBytes($dispatcherSource)) -Protected
        Write-PreflightTestFile -Path $envelopePath -Bytes ([byte[]]@()) -Protected
        Write-PreflightTestFile -Path $stdoutPath -Bytes ([byte[]]@()) -Protected
        Write-PreflightTestFile -Path $stderrPath -Bytes ([byte[]]@()) -Protected
        Write-PreflightTestFile -Path $resultPath -Bytes ([byte[]]@()) -Protected
        Write-PreflightTestFile -Path $progressPath -Bytes ([Text.Encoding]::ASCII.GetBytes('runner-start')) -Protected

        $powershell51 = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
        $powershellSha256 = (Get-FileHash -LiteralPath $powershell51 -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $requestBase64 = $null
        if ($null -ne $requestBytes) { $requestBase64 = [Convert]::ToBase64String($requestBytes) }
        $envelope = [ordered]@{
            schemaVersion = 1
            callDirectory = $callDirectory
            targetPath = $targetPath
            targetSha256 = $targetSha256
            targetArguments = @($targetArguments)
            requestBase64 = $requestBase64
            powerShellPath = $powershell51
            powerShellSha256 = $powershellSha256
        }
        $envelopeBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes((ConvertTo-Json -InputObject $envelope -Depth 8 -Compress -ErrorAction Stop))
        if ($envelopeBytes.Length -gt 2097152) { throw 'Synthetic runner request exceeded the envelope limit.' }
        [IO.File]::WriteAllBytes($envelopePath,$envelopeBytes)
        $null = Assert-CvrIdleCaptureAcl -Path $callDirectory -Directory
        foreach ($path in @($dispatcherPath,$envelopePath,$stdoutPath,$stderrPath,$resultPath,$progressPath)) {
            $null = Assert-CvrIdleCaptureAcl -Path $path
        }

        $runnerArguments = @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$dispatcherPath,'-EnvelopePath',$envelopePath)
        $deadlineMilliseconds = if ($ExpectedHostTimeout) { 45000 } else { $HostDeadlineSeconds * 1000 }
        $nativeProcess = Start-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $powershell51 -ArgumentList $runnerArguments -WorkingDirectory ([IO.Path]::GetTempPath()) -ExpectedSha256 $powershellSha256 -DeadlineWatch $watch -DeadlineMilliseconds $deadlineMilliseconds -CleanupTimeoutMilliseconds 5000
        if ($ExpectedHostTimeout) {
            # Start the 2s synthetic timeout only after child-wait readiness; startup stays under the 45s outer bound.
            $readinessWatch = [Diagnostics.Stopwatch]::StartNew()
            $readyDeadline = [Math]::Min(8000,($deadlineMilliseconds - [int]$watch.ElapsedMilliseconds - 2000))
            while ($readyDeadline -gt [int]$watch.ElapsedMilliseconds -and $runnerPhase -cne 'child-wait') {
                try {
                    if (Test-Path -LiteralPath $progressPath -PathType Leaf) {
                        $observedPhase = [IO.File]::ReadAllText($progressPath,[Text.Encoding]::ASCII).Trim()
                        if ($observedPhase -in @('runner-start','envelope-read','target-identity','process-start','stdin-write','child-wait','output-drain','result-write')) {
                            $runnerPhase = [string]$observedPhase
                        }
                    }
                } catch {}
                if ($runnerPhase -cne 'child-wait') { Start-Sleep -Milliseconds 25 }
            }
            $readinessWatch.Stop()
            $readinessMilliseconds = [int]$readinessWatch.ElapsedMilliseconds
            $readinessReady = $runnerPhase -ceq 'child-wait'
            Write-Host ('STCVRC_PREFLIGHT_READINESS case={0} phase={1} ready={2} elapsed_ms={3}' -f $CaseName,$runnerPhase,$readinessReady.ToString().ToLowerInvariant(),$readinessMilliseconds)
        }
        $operationTimeout = $HostDeadlineSeconds * 1000
        $operationWatch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $null = Complete-CvrNativeJobProcess -NativeProcess $nativeProcess -OperationTimeoutMilliseconds $operationTimeout
        } catch {
            $waitException = $_.Exception
        } finally {
            $operationWatch.Stop()
            $operationMilliseconds = [int]$operationWatch.ElapsedMilliseconds
        }
    } catch {
        if ($null -eq $waitException) { $waitException = $_.Exception }
    } finally {
        if ($nativeProcess) {
            try {
                $cleanup = Stop-CvrNativeProcessTree -NativeProcess $nativeProcess
                $cleanupConfirmed = [bool]$cleanup.confirmed
                if (-not $cleanupConfirmed) { $script:preflightChildTreeStopUnconfirmed = $true }
            } catch {
                $cleanupException = $_.Exception
                $script:preflightChildTreeStopUnconfirmed = $true
            }
        } elseif ($waitException -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$waitException.TreeStopped) {
            $cleanupConfirmed = $false
            $script:preflightChildTreeStopUnconfirmed = $true
        }
        if ($progressPath -and (Test-Path -LiteralPath $progressPath -PathType Leaf)) {
            try {
                $observedPhase = [IO.File]::ReadAllText($progressPath,[Text.Encoding]::ASCII).Trim()
                if ($observedPhase -in @('runner-start','envelope-read','target-identity','process-start','stdin-write','child-wait','output-drain','result-write')) {
                    $runnerPhase = [string]$observedPhase
                }
            } catch {}
        }
        $watch.Stop()
    }

    if ($callDirectory -and $cleanupConfirmed -and -not $script:preflightChildTreeStopUnconfirmed) {
        try {
            $callDirectoryFull = [IO.Path]::GetFullPath($callDirectory)
            $rootPrefix = $fixtureRootFull.TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
            if (-not $callDirectoryFull.StartsWith($rootPrefix,[StringComparison]::OrdinalIgnoreCase) -or
                [IO.Path]::GetFileName($callDirectoryFull) -notmatch '^preflight-command-[0-9a-f]{32}$') {
                throw 'Synthetic runner cleanup target failed identity validation.'
            }
            if ($nativeProcess -and -not ($waitException -is [Stcvrc.CvrNativeProcessException] -and [bool]$waitException.TimedOut)) {
                if (-not (Test-Path -LiteralPath $resultPath -PathType Leaf) -or
                    (Get-Item -LiteralPath $resultPath -Force -ErrorAction Stop).Length -lt 1 -or
                    (Get-Item -LiteralPath $resultPath -Force -ErrorAction Stop).Length -gt 32768) {
                    throw 'Synthetic runner did not produce a bounded result record.'
                }
                $runnerRecord = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($resultPath,[Text.UTF8Encoding]::new($false,$true))) -ErrorAction Stop
                $allowedPhases = @('runner-start','envelope-read','target-identity','process-start','stdin-write','child-wait','output-drain','result-write')
                if ($runnerRecord.schemaVersion -ne 1 -or $runnerRecord.completed -isnot [bool] -or
                    [string]$runnerRecord.phase -notin $allowedPhases -or
                    $runnerRecord.failureType -isnot [string] -or
                    (($runnerRecord.failureLine -isnot [int]) -and ($runnerRecord.failureLine -isnot [long]))) {
                    throw 'Synthetic runner result schema is invalid.'
                }
                if (-not [bool]$runnerRecord.completed) {
                    $safeType = if ([string]$runnerRecord.failureType -match '^[A-Za-z][A-Za-z0-9.]{0,63}$') { [string]$runnerRecord.failureType } else { 'unknown' }
                    $safeLine = if (($runnerRecord.failureLine -is [int] -or $runnerRecord.failureLine -is [long]) -and [long]$runnerRecord.failureLine -ge 0) { [long]$runnerRecord.failureLine } else { 0 }
                    $runnerFailure = 'Synthetic target runner failed phase={0} type={1} line={2}.' -f [string]$runnerRecord.phase,$safeType,$safeLine
                } else {
                    if ((($runnerRecord.exitCode -isnot [int]) -and ($runnerRecord.exitCode -isnot [long])) -or
                        (($runnerRecord.stdoutLength -isnot [int]) -and ($runnerRecord.stdoutLength -isnot [long])) -or
                        (($runnerRecord.stderrLength -isnot [int]) -and ($runnerRecord.stderrLength -isnot [long])) -or
                        [long]$runnerRecord.stdoutLength -lt 0 -or [long]$runnerRecord.stdoutLength -gt 4096 -or
                        [long]$runnerRecord.stderrLength -lt 0 -or [long]$runnerRecord.stderrLength -gt 4096) {
                        throw 'Synthetic runner result lengths or exit code are invalid.'
                    }
                    foreach ($path in @($stdoutPath,$stderrPath)) {
                        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
                        if (-not $item -or $item.Length -gt 16384) { throw 'Synthetic runner output file exceeded its byte limit.' }
                        $null = Assert-CvrIdleCaptureAcl -Path $path
                    }
                    $stdout = [IO.File]::ReadAllText($stdoutPath,[Text.UTF8Encoding]::new($false,$true))
                    $stderr = [IO.File]::ReadAllText($stderrPath,[Text.UTF8Encoding]::new($false,$true))
                    if ($stdout.Length -ne [long]$runnerRecord.stdoutLength -or $stderr.Length -ne [long]$runnerRecord.stderrLength) {
                        throw 'Synthetic runner output length did not match its result record.'
                    }
                    $document = $null
                    if ($stdout -match '^\s*\{') { try { $document = ConvertFrom-Json -InputObject $stdout -ErrorAction Stop } catch {} }
                    $childResult = [PSCustomObject]@{
                        ExitCode = [int]$runnerRecord.exitCode
                        StdOut = $stdout
                        StdErr = $stderr
                        Document = $document
                        TimedOut = $false
                        ChildStopped = [bool]$cleanup.confirmed
                        ChildExitCode = [int]$runnerRecord.exitCode
                    }
                }
            }
        } catch {
            $runnerFailure = 'Synthetic runner result failed validation type={0}.' -f $_.Exception.GetType().Name
        } finally {
            Remove-Item -LiteralPath $callDirectoryFull -Recurse -Force -ErrorAction Stop
        }
    }

    if ($waitException -is [Stcvrc.CvrNativeProcessException] -and [bool]$waitException.TimedOut) {
        $waitReason = if ($waitException.Reason -in @('operation-timeout','tree-stop-unconfirmed','job-query','process-exit','identity-mismatch','deadline-expired','launch-failed')) { [string]$waitException.Reason } else { 'unknown' }
        Write-Host ('STCVRC_PREFLIGHT_CHILD_TIMEOUT case={0} phase={1} readiness_ms={2} wait_ms={3} elapsed_ms={4} reason={5} timedOut=true' -f $CaseName,$runnerPhase,$readinessMilliseconds,$operationMilliseconds,$watch.ElapsedMilliseconds,$waitReason)
    }
    if ($cleanup) {
        $cleanupResult = $cleanup.result
        $rootExited = if ($cleanupResult) { [bool]$cleanupResult.RootExited } else { $false }
        $active = if ($cleanupResult) { [string]$cleanupResult.ActiveProcesses } else { 'unknown' }
        if ($CaseName -ceq 'preflight-parent-deadline') {
            Write-Host ('STCVRC_PREFLIGHT_CHILD_CLEANUP case={0} tree_stopped={1} root_exited={2} active_processes={3}' -f
                $CaseName,$cleanupConfirmed.ToString().ToLowerInvariant(),$rootExited.ToString().ToLowerInvariant(),$active)
        }
    }

    if ($ExpectedHostTimeout) {
        return [PSCustomObject]@{
            ExitCode = if ($childResult) { $childResult.ExitCode } else { $null }
            StdOut = if ($childResult) { $childResult.StdOut } else { '' }
            StdErr = if ($childResult) { $childResult.StdErr } else { '' }
            Document = if ($childResult) { $childResult.Document } else { $null }
            WaitException = $waitException
            CleanupConfirmed = [bool]$cleanupConfirmed
            CleanupResult = $cleanup
            ProgressPhase = $runnerPhase
            ReadinessMilliseconds = [int]$readinessMilliseconds
            OperationMilliseconds = [int]$operationMilliseconds
            ElapsedMilliseconds = [int]$watch.ElapsedMilliseconds
            HostTimedOut = [bool]($waitException -is [Stcvrc.CvrNativeProcessException] -and [bool]$waitException.TimedOut)
        }
    }
    if ($waitException) {
        $safeType = $waitException.GetType().Name
        if ($safeType -notmatch '^[A-Za-z][A-Za-z0-9.]{0,63}$') { $safeType = 'unknown' }
        $safePhase = if ($runnerPhase -in @('runner-start','envelope-read','target-identity','process-start','stdin-write','child-wait','output-drain','result-write')) { $runnerPhase } else { 'unknown' }
        throw ('Synthetic target runner failed phase={0} type={1}.' -f $safePhase,$safeType)
    }
    if ($cleanupException) { throw ('Synthetic target cleanup failed type={0}.' -f $cleanupException.GetType().Name) }
    if ($runnerFailure) { throw $runnerFailure }
    if (-not $childResult) { throw 'Synthetic target runner did not return a result.' }
    return $childResult
}

function Invoke-CaptureOperatorTestCommand(
    [string]$BootstrapPath,
    [string]$OperatorPath,
    [string]$StageRoot,
    [string]$ManifestSha256,
    [string]$RequestPath,
    [string]$ScenarioPath,
    [Parameter(Mandatory)][string]$CaseName,
    [int]$TimeoutSeconds = 30,
    [string]$ProgressPath
) {
    $arguments = @(
        '-OperatorPath', $OperatorPath,
        '-StageRoot', $StageRoot,
        '-ExpectedPackageManifestSha256', $ManifestSha256,
        '-RequestPath', $RequestPath,
        '-ScenarioPath', $ScenarioPath,
        '-TimeoutSeconds', [string]$TimeoutSeconds
    )
    if (-not [string]::IsNullOrWhiteSpace($ProgressPath)) { $arguments += @('-ProgressPath',$ProgressPath) }
    return Invoke-PreflightTestCommand -ScriptPath $BootstrapPath -ScriptArguments $arguments -CaseName $CaseName -TimeoutSeconds 30
}

function Get-CaptureOperatorOutputCounts([string]$LocalRoot) {
    return [PSCustomObject]@{
        Capture = @(Get-ChildItem -LiteralPath $LocalRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop).Count
        Plan = @(Get-ChildItem -LiteralPath $LocalRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop).Count
        Preflight = @(Get-ChildItem -LiteralPath $LocalRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop).Count
    }
}

function Assert-CaptureOperatorNoOutput([object]$Before, [object]$After, [string]$Reason) {
    Assert-PreflightTest (
        $Before.Capture -eq $After.Capture -and
        $Before.Plan -eq $After.Plan -and
        $Before.Preflight -eq $After.Preflight
    ) ('Capture operator ' + $Reason + ' refusal created protected output.')
}

function Get-CaptureOperatorPublicAudit {
    param(
        [AllowEmptyString()][string]$StdOut,
        [AllowEmptyString()][string]$StdErr,
        [string]$ExpectedStatus,
        [string[]]$ProtectedValues = @()
    )

    $singleJsonRecord = $false
    $schemaMatch = $false
    $protectedValueFound = $false
    $pidFieldPresent = $false
    $document = $null
    $records = @($StdOut -split '\r?\n' | Where-Object { -not [string]::IsNullOrEmpty($_) })
    if ($records.Count -eq 1) {
        $jsonLine = $records[0].Trim()
        if ($jsonLine.StartsWith('{') -and $jsonLine.EndsWith('}')) {
            try {
                $document = ConvertFrom-Json -InputObject $jsonLine -ErrorAction Stop
                $singleJsonRecord = $true
            } catch {
                $document = $null
            }
        }
    }

    if ($document -is [PSCustomObject]) {
        $actualNames = @($document.PSObject.Properties | ForEach-Object { [string]$_.Name })
        foreach ($name in $actualNames) {
            if ($name -match '(?i)(pid|processid)') { $pidFieldPresent = $true }
        }

        $expectedNames = @('status','reason','result','exitCode')
        if ($ExpectedStatus -ceq 'COMPLETE') {
            $expectedNames += @('timedOut','childStopped','receiptId','planSha256','sourceManifestSha256')
            if ($actualNames -ccontains 'childExitCode') { $expectedNames += 'childExitCode' }
        }

        $schemaMatch = $actualNames.Count -eq $expectedNames.Count
        foreach ($name in $expectedNames) {
            if ($actualNames -cnotcontains $name) { $schemaMatch = $false }
            $tokenPattern = '"' + [regex]::Escape($name) + '"\s*:'
            if ([regex]::Matches($jsonLine, $tokenPattern).Count -ne 1) { $schemaMatch = $false }
        }

        $typed = (
            $document.status -is [string] -and
            $document.reason -is [string] -and [string]$document.reason -cmatch '^[a-z][a-z0-9-]{0,63}$' -and
            $document.result -is [string] -and [string]$document.result -cin @('UNKNOWN','PASS','FAIL','TIMEOUT') -and
            $document.exitCode -is [int] -and [int]$document.exitCode -in @(0,1,2,124) -and
            [string]$document.status -ceq $ExpectedStatus
        )
        if ($ExpectedStatus -ceq 'COMPLETE') {
            $typed = $typed -and
                $document.timedOut -is [bool] -and
                $document.childStopped -is [bool] -and
                $document.receiptId -is [string] -and [string]$document.receiptId -cmatch '^[0-9a-f]{32}$' -and
                $document.planSha256 -is [string] -and [string]$document.planSha256 -cmatch '^[0-9a-f]{64}$' -and
                $document.sourceManifestSha256 -is [string] -and [string]$document.sourceManifestSha256 -cmatch '^[0-9a-f]{64}$'
            if ($actualNames -ccontains 'childExitCode') { $typed = $typed -and $document.childExitCode -is [int] }
        } else {
            $typed = $typed -and [string]$document.result -ceq 'UNKNOWN' -and [int]$document.exitCode -eq 2
        }
        $schemaMatch = $schemaMatch -and $typed
    }

    foreach ($protected in @($ProtectedValues)) {
        if ([string]::IsNullOrEmpty([string]$protected)) { continue }
        $jsonEncoded = ConvertTo-Json -InputObject ([string]$protected) -Compress -ErrorAction Stop
        $jsonEncodedValue = $jsonEncoded.Substring(1, $jsonEncoded.Length - 2)
        if ($StdOut.Contains([string]$protected) -or $StdOut.Contains($jsonEncodedValue) -or
            $StdErr.Contains([string]$protected) -or $StdErr.Contains($jsonEncodedValue)) {
            $protectedValueFound = $true
        }
        if ($document -is [PSCustomObject]) {
            foreach ($property in $document.PSObject.Properties) {
                if ($property.Value -is [string] -and $property.Value.Contains([string]$protected)) {
                    $protectedValueFound = $true
                }
            }
        }
    }

    return [PSCustomObject]@{
        singleJsonRecord = [bool]$singleJsonRecord
        schemaMatch = [bool]$schemaMatch
        protectedValueFound = [bool]$protectedValueFound
        pidFieldPresent = [bool]$pidFieldPresent
    }
}

function Assert-CaptureOperatorSchemaFixtures {
    $safeComplete = [ordered]@{
        status = 'COMPLETE'
        reason = 'preflight-complete'
        result = 'PASS'
        exitCode = 0
        timedOut = $false
        childStopped = $true
        childExitCode = 0
        receiptId = ('8101' + ('c' * 28))
        planSha256 = (('a' * 60) + '8102')
        sourceManifestSha256 = (('b' * 60) + '8101')
    }
    $safeJson = ConvertTo-Json -InputObject $safeComplete -Depth 4 -Compress -ErrorAction Stop
    $safeAudit = Get-CaptureOperatorPublicAudit -StdOut $safeJson -StdErr '' -ExpectedStatus 'COMPLETE'
    Assert-PreflightTest (
        $safeAudit.singleJsonRecord -and $safeAudit.schemaMatch -and
        -not $safeAudit.protectedValueFound -and -not $safeAudit.pidFieldPresent
    ) 'Safe digest and receipt PID-digit fixture was rejected.'

    $refusal = [ordered]@{ status = 'INCOMPLETE'; reason = 'stage-pin'; result = 'UNKNOWN'; exitCode = 2 }
    $refusalJson = ConvertTo-Json -InputObject $refusal -Depth 4 -Compress -ErrorAction Stop
    $refusalAudit = Get-CaptureOperatorPublicAudit -StdOut $refusalJson -StdErr '' -ExpectedStatus 'INCOMPLETE'
    Assert-PreflightTest ($refusalAudit.singleJsonRecord -and $refusalAudit.schemaMatch) 'Minimal refusal schema fixture was rejected.'

    $pidLeak = [ordered]@{}
    foreach ($entry in $safeComplete.GetEnumerator()) { $pidLeak[$entry.Key] = $entry.Value }
    $pidLeak['processId'] = 8101
    $pidAudit = Get-CaptureOperatorPublicAudit -StdOut (ConvertTo-Json -InputObject $pidLeak -Depth 4 -Compress) -StdErr '' -ExpectedStatus 'COMPLETE'
    Assert-PreflightTest ($pidAudit.singleJsonRecord -and -not $pidAudit.schemaMatch -and $pidAudit.pidFieldPresent) 'Numeric PID field was not rejected.'

    $badDigest = [ordered]@{}
    foreach ($entry in $safeComplete.GetEnumerator()) { $badDigest[$entry.Key] = $entry.Value }
    $badDigest['planSha256'] = '8101'
    $digestAudit = Get-CaptureOperatorPublicAudit -StdOut (ConvertTo-Json -InputObject $badDigest -Depth 4 -Compress) -StdErr '' -ExpectedStatus 'COMPLETE'
    Assert-PreflightTest (-not $digestAudit.schemaMatch) 'Invalid digest schema was not rejected.'

    $rawAudit = Get-CaptureOperatorPublicAudit -StdOut ($safeJson + ' raw') -StdErr '' -ExpectedStatus 'COMPLETE'
    $twoRecordAudit = Get-CaptureOperatorPublicAudit -StdOut ($safeJson + [Environment]::NewLine + $refusalJson) -StdErr '' -ExpectedStatus 'COMPLETE'
    Assert-PreflightTest (-not $rawAudit.singleJsonRecord -and -not $rawAudit.schemaMatch) 'Raw stdout suffix was not rejected.'
    Assert-PreflightTest (-not $twoRecordAudit.singleJsonRecord -and -not $twoRecordAudit.schemaMatch) 'Multiple JSON records were not rejected.'

    $protectedPath = 'C:\stcvrc-ci\synthetic\protected-stage'
    $pathLeak = [ordered]@{}
    foreach ($entry in $safeComplete.GetEnumerator()) { $pathLeak[$entry.Key] = $entry.Value }
    $pathLeak['stageRoot'] = $protectedPath
    $pathJson = ConvertTo-Json -InputObject $pathLeak -Depth 4 -Compress
    $encodedPath = (ConvertTo-Json -InputObject $protectedPath -Compress).Trim('"')
    $pathAudit = Get-CaptureOperatorPublicAudit -StdOut $pathJson -StdErr '' -ExpectedStatus 'COMPLETE' -ProtectedValues @($protectedPath)
    $stderrAudit = Get-CaptureOperatorPublicAudit -StdOut $safeJson -StdErr $protectedPath -ExpectedStatus 'COMPLETE' -ProtectedValues @($protectedPath)
    Assert-PreflightTest (
        -not $pathJson.Contains($protectedPath) -and $pathJson.Contains($encodedPath) -and
        $pathAudit.protectedValueFound -and -not $pathAudit.schemaMatch -and $stderrAudit.protectedValueFound
    ) 'Escaped path or protected stderr fixture was not rejected.'
}

function Assert-CaptureOperatorResponse(
    [object]$Invocation,
    [string]$ExpectedStatus,
    [string]$ExpectedReason,
    [string]$StageRoot,
    [string]$RequestPath,
    [string]$TargetIdentity,
    [string]$ServiceImagePath,
    [string]$OwnerSid
) {
    $result = $Invocation.Document
    $observedStatus = if ($result -and [string]$result.status -match '^(COMPLETE|REFUSED|INCOMPLETE)$') { [string]$result.status } else { 'missing' }
    $observedReason = if ($result -and [string]$result.reason -match '^[a-z][a-z0-9-]{0,63}$') { [string]$result.reason } else { 'missing' }
    $reportedExit = if ($result -and [string]$result.exitCode -match '^-?\d{1,3}$') { [string]$result.exitCode } else { 'missing' }
    $processExit = if ($Invocation.ExitCode -is [int] -or $Invocation.ExitCode -is [long]) { [string]$Invocation.ExitCode } else { 'missing' }
    Assert-PreflightTest (
        $null -ne $result -and
        $Invocation.ExitCode -eq [int]$result.exitCode -and
        [int]$result.exitCode -eq 2 -and
        [string]$result.status -ceq $ExpectedStatus -and
        [string]$result.reason -ceq $ExpectedReason
    ) ('Capture operator did not return the expected ' + $ExpectedStatus + '/' + $ExpectedReason +
        ' status. Observed status=' + $observedStatus + ' reason=' + $observedReason +
        ' resultExit=' + $reportedExit + ' processExit=' + $processExit + '.')
    $privacyAudit = Get-CaptureOperatorPublicAudit -StdOut $Invocation.StdOut -StdErr $Invocation.StdErr -ExpectedStatus $ExpectedStatus -ProtectedValues @($StageRoot,$RequestPath,$TargetIdentity,$ServiceImagePath,$OwnerSid)
    Assert-PreflightTest (
        $privacyAudit.singleJsonRecord -and $privacyAudit.schemaMatch -and
        -not $privacyAudit.protectedValueFound -and -not $privacyAudit.pidFieldPresent
    ) ('Capture operator response audit failed. json=' + $privacyAudit.singleJsonRecord +
        ' schema=' + $privacyAudit.schemaMatch + ' protected=' + $privacyAudit.protectedValueFound +
        ' pidField=' + $privacyAudit.pidFieldPresent + '.')
    Assert-PreflightTest (
        -not $Invocation.StdErr.Contains('8101') -and
        -not $Invocation.StdErr.Contains('8102') -and
        -not $Invocation.StdErr.Contains('8103') -and
        -not $Invocation.StdErr.Contains('8111') -and
        -not $Invocation.StdErr.Contains('8121')
    ) 'Capture operator disclosed a protected process id to stderr.'
}

function Assert-PreflightReceipt(
    [object]$Invocation,
    [string]$ExpectedResult,
    [int]$ExpectedExitCode,
    [object]$ExpectedChildExitCode,
    [bool]$ExpectedTimedOut,
    [string]$StageRoot
) {
    $receipt = $Invocation.Document
    Assert-PreflightTest ($null -ne $receipt) 'Preflight did not emit its bounded result record.'
    Assert-PreflightTest ($Invocation.ExitCode -eq $ExpectedExitCode) 'Preflight process exit code did not match its result.'
    Assert-PreflightTest ($receipt.result -ceq $ExpectedResult -and [int]$receipt.exitCode -eq $ExpectedExitCode) 'Preflight result and exit fields were not distinct and correct.'
    Assert-PreflightTest ($receipt.timedOut -is [bool] -and $receipt.timedOut -ceq $ExpectedTimedOut) 'Preflight timeout field was missing or incorrect.'
    Assert-PreflightTest ($receipt.childStopped -is [bool]) 'Preflight child-stop evidence was missing.'
    if ($ExpectedResult -ceq 'PASS') {
        Assert-PreflightTest ($receipt.childStopped -and $receipt.childExitCode -eq $ExpectedChildExitCode) 'Successful Preflight did not prove its child exit.'
    } elseif ($ExpectedResult -ceq 'FAIL') {
        Assert-PreflightTest ($receipt.childStopped -and $receipt.childExitCode -eq $ExpectedChildExitCode) 'Failed Preflight did not preserve the child exit.'
    } else {
        Assert-PreflightTest ($receipt.childStopped -and ($null -eq $receipt.childExitCode -or [string]$receipt.childExitCode -match '^-?\d+$')) 'Timed out Preflight did not prove stop or preserve the available child exit.'
    }
    Assert-PreflightTest ($receipt.planSha256 -match '^[0-9a-f]{64}$' -and $receipt.sourceManifestSha256 -match '^[0-9a-f]{64}$') 'Preflight receipt did not bind the plan and manifest.'
    Assert-PreflightTest ($receipt.receiptId -match '^[0-9a-f]{32}$') 'Preflight receipt identifier is malformed.'
    $resultDirectory = Join-Path (Join-Path $StageRoot 'local') ('preflight-idle-' + $receipt.receiptId)
    $resultPath = Join-Path $resultDirectory 'result.json'
    Assert-PreflightTest (Test-Path -LiteralPath $resultPath -PathType Leaf) 'Preflight result file is missing; outcome is UNKNOWN.'
    $null = Assert-CvrIdleCaptureAcl -Path $resultDirectory -Directory
    $null = Assert-CvrIdleCaptureAcl -Path $resultPath
    $stored = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($resultPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    Assert-PreflightTest ($stored.result -ceq $receipt.result -and
        [int]$stored.exitCode -eq [int]$receipt.exitCode -and
        $stored.timedOut -ceq $receipt.timedOut -and
        $stored.childExitCode -eq $receipt.childExitCode -and
        $stored.childStopped -ceq $receipt.childStopped) 'Persisted Preflight receipt did not match the process result.'
    Assert-PreflightTest ((Get-Item -LiteralPath $resultPath).Length -le 4096) 'Persisted Preflight diagnostics exceeded the output limit.'
    Assert-PreflightTest (-not $Invocation.StdOut.Contains($StageRoot) -and -not $Invocation.StdErr.Contains($StageRoot)) 'Preflight output disclosed a local path.'
    Assert-PreflightTest (-not $Invocation.StdOut.Contains('stcvrc-ci-synthetic-preflight') -and -not $Invocation.StdErr.Contains('stcvrc-ci-synthetic-preflight')) 'Preflight output disclosed target identity.'
}

Assert-CaptureOperatorSchemaFixtures

$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('stcvrc-preflight-' + [Guid]::NewGuid().ToString('N'))
$packageRoot = Join-Path $fixtureRoot 'stage'
$toolsStageRoot = Join-Path $packageRoot 'tools'
$networkLabStageRoot = Join-Path $toolsStageRoot 'network-lab'
$localRoot = Join-Path $packageRoot 'local'
$stageFilesRoot = Join-Path $packageRoot 'pins'
$payloadRoot = Join-Path $packageRoot 'payload'
function Get-PreflightRuntimeAclSha256([string]$Path) {
    $sddl = [string](Get-Acl -LiteralPath $Path -ErrorAction Stop).Sddl
    $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($sddl)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Start-PreflightRuntimeProbeProcess([string]$PowerShellPath,[string]$ScriptPath,[string[]]$ScriptArguments) {
    $parts = @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',(Quote-PreflightTestArgument $ScriptPath))
    foreach ($argument in $ScriptArguments) { $parts += Quote-PreflightTestArgument ([string]$argument) }
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $PowerShellPath
    $startInfo.Arguments = $parts -join ' '
    $startInfo.WorkingDirectory = [IO.Path]::GetTempPath()
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    if (-not $process.Start()) { $process.Dispose(); throw 'Synthetic runtime probe process did not start.' }
    return $process
}

function Wait-PreflightRuntimeProbeJson([string]$Path,[System.Diagnostics.Process]$Primary,[int]$TimeoutSeconds) {
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            try {
                $value = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path)) -ErrorAction Stop
                if ($value -is [PSCustomObject]) { return $value }
            } catch {}
        }
        if ($Primary.HasExited) { throw 'Synthetic runtime probe process exited before readiness.' }
        Start-Sleep -Milliseconds 50
    }
    throw 'Synthetic runtime probe readiness exceeded its deadline.'
}

function Get-PreflightRuntimeProbeProcessEvidence([int]$ProcessId) {
    $rows = @(Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $ProcessId" -Property @('Name','ExecutablePath','ProcessId','ParentProcessId') -ErrorAction Stop)
    if ($rows.Count -ne 1 -or -not $rows[0].ExecutablePath) { throw 'Synthetic runtime probe process identity is unavailable.' }
    $owner = Invoke-CimMethod -InputObject $rows[0] -MethodName GetOwnerSid -ErrorAction Stop
    if (-not $owner -or [int]$owner.ReturnValue -ne 0 -or [string]$owner.Sid -notmatch '^S-\d(-\d+)+$') {
        throw 'Synthetic runtime probe process owner is unavailable.'
    }
    return [PSCustomObject]@{
        processId = [int]$rows[0].ProcessId
        parentProcessId = [int]$rows[0].ParentProcessId
        imagePath = [IO.Path]::GetFullPath([string]$rows[0].ExecutablePath)
        imageName = [string]$rows[0].Name
        ownerSid = [string]$owner.Sid
        sha256 = (Get-FileHash -LiteralPath $rows[0].ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        aclSha256 = Get-PreflightRuntimeAclSha256 -Path $rows[0].ExecutablePath
    }
}

function Stop-PreflightRuntimeProbeProcesses([System.Collections.Generic.List[System.Diagnostics.Process]]$Processes,[string[]]$StopPaths) {
    foreach ($path in $StopPaths) {
        if (-not [string]::IsNullOrEmpty($path)) {
            try { [IO.File]::WriteAllText($path,'stop',[Text.UTF8Encoding]::new($false)) } catch {}
        }
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while ([DateTime]::UtcNow -lt $deadline) {
        $running = $false
        foreach ($process in $Processes) {
            if ($process -and -not $process.HasExited) { $running = $true }
        }
        if (-not $running) { break }
        Start-Sleep -Milliseconds 50
    }
    foreach ($process in $Processes) {
        if ($process -and -not $process.HasExited) {
            try { $process.Kill() } catch {}
        }
    }
    foreach ($process in $Processes) {
        if (-not $process) { continue }
        try {
            if (-not $process.WaitForExit(5000) -or -not $process.HasExited) {
                throw 'Synthetic runtime probe process stop was not proven.'
            }
        } finally { $process.Dispose() }
    }
    $Processes.Clear()
}

$targetIdentity = 'stcvrc-ci-synthetic-preflight'
$originalAppData = $env:APPDATA
$originalProgramData = $env:ProgramData
$originalProgramFiles = $env:ProgramFiles
$legacyFixture = $null
$runtimeProbeProcesses = [Collections.Generic.List[System.Diagnostics.Process]]::new()
$runtimeProbeStopPaths = @()
$script:preflightChildTreeStopUnconfirmed = $false
try {
    New-PreflightTestDirectory $fixtureRoot
    $env:APPDATA = Join-Path $fixtureRoot 'appdata'
    New-PreflightTestDirectory $env:APPDATA
    $env:ProgramData = Join-Path $fixtureRoot 'program-data'
    $serviceExeDirectory = Join-Path (Join-Path $env:ProgramData 'clash-verge-service') 'bin'
    New-PreflightTestDirectory $env:ProgramData
    New-PreflightTestDirectory (Join-Path $env:ProgramData 'clash-verge-service')
    New-PreflightTestDirectory $serviceExeDirectory
    $script:issue136OwnerSid = [string][Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $script:issue136OwnerKey = Get-CvrIdleServiceOwnerKey -Sid $script:issue136OwnerSid
    $script:issue136StateRoot = Join-Path $env:ProgramData 'clash-verge-service'
    $script:issue136ActiveOwnerPath = Join-Path $script:issue136StateRoot 'active-owner.json'
    $script:issue136DesiredStatePath = Join-Path (Join-Path (Join-Path $script:issue136StateRoot 'users') $script:issue136OwnerKey) 'desired-state.json'
    Write-CvrIdleServiceIntentFixture -CoreShouldBeRunning $false -DesiredGeneration 1
    $script:issue136DesiredStateBaseline = [IO.File]::ReadAllBytes($script:issue136DesiredStatePath)
    $script:issue136ActiveOwnerShaBaseline = (Get-FileHash -LiteralPath $script:issue136ActiveOwnerPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $script:issue136DesiredStateShaBaseline = (Get-FileHash -LiteralPath $script:issue136DesiredStatePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $legacyFixture = New-CvrSyntheticLegacyPreimage
    New-PreflightTestDirectory $packageRoot
    New-PreflightTestDirectory $toolsStageRoot
    New-PreflightTestDirectory $networkLabStageRoot
    New-PreflightTestDirectory $localRoot
    New-PreflightTestDirectory $stageFilesRoot
    New-PreflightTestDirectory $payloadRoot
    New-PreflightTestDirectory (Join-Path $payloadRoot 'cvr-2.5.10')
    New-PreflightTestDirectory (Join-Path $payloadRoot 'cvr-2.5.8')

    $runtimeProbePowerShellPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $runtimeProbePowerShellBytes = [IO.File]::ReadAllBytes($runtimeProbePowerShellPath)
    $pinBytes = [ordered]@{
        gui258 = [byte[]]@(2, 5, 8, 1)
        serviceExe258 = $runtimeProbePowerShellBytes
        candidateCore = $runtimeProbePowerShellBytes
        updateInstaller = [byte[]]@(2, 5, 10, 1)
        updateHelper = [byte[]]@(2, 7, 7, 1)
        recoveryInstaller = [byte[]]@(2, 5, 8, 3)
        recoveryHelper = [byte[]]@(2, 7, 6, 1)
    }
    $pinPaths = [ordered]@{}
    $stagePinPaths = [ordered]@{}
    $manifestEntries = @()
    $pinFileNames = @{
        gui258 = 'Clash Verge.exe'
        serviceExe258 = 'clash-verge-service.exe'
    }
    $payloadFileNames = @{
        candidateCore = 'verge-mihomo.exe'
        updateInstaller = 'Clash.Verge_2.5.10_x64-setup.exe'
        updateHelper = 'cvr-2.5.10\clash-verge-service-install.exe'
        recoveryInstaller = 'Clash.Verge_2.5.8_x64-setup.exe'
        recoveryHelper = 'cvr-2.5.8\clash-verge-service-install.exe'
    }
    foreach ($name in $pinBytes.Keys) {
        if ($payloadFileNames.ContainsKey($name)) {
            $fileName = $payloadFileNames[$name]
            $path = Join-Path $payloadRoot $fileName
            $archivePath = 'payload/' + $fileName.Replace('\','/')
        } else {
            $fileName = if ($pinFileNames.ContainsKey($name)) { $pinFileNames[$name] } else { $name + '.bin' }
            $path = Join-Path $stageFilesRoot $fileName
            $archivePath = 'pins/' + $fileName
        }
        Write-PreflightTestFile -Path $path -Bytes $pinBytes[$name] -Protected
        $pinPaths[$name] = $path
        $stagePinPaths[$name] = $path
        $manifestEntries += [ordered]@{
            path = $archivePath
            sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }

    $runtimeProbeServiceManifestPath = Join-Path $payloadRoot 'cvr-2.5.10\clash-verge-service.exe'
    Write-PreflightTestFile -Path $runtimeProbeServiceManifestPath -Bytes $runtimeProbePowerShellBytes -Protected
    $manifestEntries += [ordered]@{
        path = 'payload/cvr-2.5.10/clash-verge-service.exe'
        sha256 = (Get-FileHash -LiteralPath $runtimeProbeServiceManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    }

    $operatorStageFiles = @(
        'windows_idle_capture_operator.ps1',
        'windows_core_preimage_paths.ps1',
        'windows_idle_baseline_guard.ps1',
        'windows_idle_service_state.ps1',
        'windows_idle_transaction.ps1',
        'windows_legacy_state_transaction.ps1',
        'windows_native_waits.ps1',
        'windows_idle_target_runtime.ps1',
        'windows_idle_preflight_package_writer.ps1',
        'windows_idle_preflight.ps1',
        'windows_idle_preflight_target_operator.ps1',
        'windows_idle_runtime_probes.ps1'
    )
    foreach ($name in $operatorStageFiles) {
        $sourcePath = Join-Path $PSScriptRoot $name
        $stagedPath = Join-Path $networkLabStageRoot $name
        Write-PreflightTestFile -Path $stagedPath -Bytes ([IO.File]::ReadAllBytes($sourcePath)) -Protected
        $manifestEntries += [ordered]@{
            path = ('tools/network-lab/' + $name)
            sha256 = (Get-FileHash -LiteralPath $stagedPath -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }

    $manifestPath = Join-Path $packageRoot 'source-manifest.json'
    Write-PreflightTestFile -Path $manifestPath -Bytes ([byte[]]@()) -Protected
    $manifest = [ordered]@{ schemaVersion = 1; scope = 'synthetic read-only Capture/Plan/Preflight'; files = $manifestEntries }
    [IO.File]::WriteAllText($manifestPath, (ConvertTo-Json -InputObject $manifest -Depth 5 -Compress), [Text.UTF8Encoding]::new($false))
    $manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $stageRoot = [IO.Path]::GetFullPath($packageRoot)
    . (Join-Path $networkLabStageRoot 'windows_idle_target_runtime.ps1')
    . (Join-Path $networkLabStageRoot 'windows_idle_preflight_target_operator.ps1')

    $syntheticProgramFilesRoot = Join-Path $fixtureRoot 'synthetic-program-files'
    $null = New-Item -ItemType Directory -Path $syntheticProgramFilesRoot -ErrorAction Stop
    $null = Set-CvrIdleCaptureAcl -Path $syntheticProgramFilesRoot -Directory
    $env:ProgramFiles = $syntheticProgramFilesRoot
    $programFilesDirectory = Join-Path $env:ProgramFiles 'Clash Verge'
    $serviceDirectory = Join-Path $fixtureRoot 'service-core'
    $null = New-Item -ItemType Directory -Path $programFilesDirectory -ErrorAction Stop
    $null = Set-CvrIdleCaptureAcl -Path $programFilesDirectory -Directory
    $null = New-Item -ItemType Directory -Path $serviceDirectory -ErrorAction Stop
    $null = Set-CvrIdleCaptureAcl -Path $serviceDirectory -Directory
    $guiPath = Join-Path $programFilesDirectory 'Clash Verge.exe'
    $serviceExePath = Join-Path $serviceExeDirectory 'clash-verge-service.exe'
    Write-PreflightTestFile -Path $guiPath -Bytes $pinBytes.gui258 -Protected
    Write-PreflightTestFile -Path $serviceExePath -Bytes $pinBytes.serviceExe258 -Protected
    $pinPaths.gui258 = $guiPath
    $pinPaths.serviceExe258 = $serviceExePath
    $programFilesPath = Join-Path $programFilesDirectory 'verge-mihomo.exe'
    $serviceCorePath = Join-Path $serviceDirectory 'verge-mihomo.exe'
    $programFilesCoreBytes = [byte[]]@(2, 5, 8, 4)
    $serviceCoreBytes = [byte[]]@(2, 5, 8, 5)
    if ($Issue135ApplyCheck) {
        $installer258 = [IO.Path]::GetFullPath([string]$env:CVR_258_INSTALLER)
        $extract258 = Join-Path ([IO.Path]::GetDirectoryName($installer258)) 'extracted'
        $recoveryCoreFiles258 = @(Get-ChildItem -LiteralPath $extract258 -File -Recurse -ErrorAction Stop | Where-Object { $_.Name -ieq 'verge-mihomo.exe' })
        if ($recoveryCoreFiles258.Count -ne 1) { throw 'Issue 135 pinned 2.5.8 installer core is missing or ambiguous.' }
        $issue135RecoveryCoreSourcePath258 = [IO.Path]::GetFullPath([string]$recoveryCoreFiles258[0].FullName)
        $recoveryCoreItem258 = Get-Item -LiteralPath $issue135RecoveryCoreSourcePath258 -Force -ErrorAction Stop
        if ($recoveryCoreItem258.PSIsContainer -or
            (([int]$recoveryCoreItem258.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'Issue 135 pinned 2.5.8 installer core is not a regular file.'
        }
        $issue135RecoveryCoreBytes258 = [IO.File]::ReadAllBytes($issue135RecoveryCoreSourcePath258)
        $issue135RecoveryCoreSha256 = Get-CvrByteArraySha256 -Bytes $issue135RecoveryCoreBytes258
        if ($issue135RecoveryCoreSha256 -notmatch '^[0-9a-f]{64}$' -or
            (Get-FileHash -LiteralPath $issue135RecoveryCoreSourcePath258 -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $issue135RecoveryCoreSha256) {
            throw 'Issue 135 pinned 2.5.8 installer core hash changed.'
        }
        if ([string]::IsNullOrWhiteSpace([string]$env:CUSTOM_CORE) -or
            [string]$env:CUSTOM_CORE_SHA256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw 'Issue 135 source-built service core pin is unavailable.'
        }
        $issue135ServiceCoreSourcePath = [IO.Path]::GetFullPath([string]$env:CUSTOM_CORE)
        $serviceCoreSourceItem = Get-Item -LiteralPath $issue135ServiceCoreSourcePath -Force -ErrorAction Stop
        if ($serviceCoreSourceItem.PSIsContainer -or
            (([int]$serviceCoreSourceItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'Issue 135 source-built service core is not a regular file.'
        }
        $issue135ServiceCoreBytes = [IO.File]::ReadAllBytes($issue135ServiceCoreSourcePath)
        $issue135ServiceCoreSha256 = Get-CvrByteArraySha256 -Bytes $issue135ServiceCoreBytes
        if ($issue135ServiceCoreSha256 -notmatch '^[0-9a-f]{64}$' -or
            $issue135ServiceCoreSha256 -cne ([string]$env:CUSTOM_CORE_SHA256).ToLowerInvariant() -or
            (Get-FileHash -LiteralPath $issue135ServiceCoreSourcePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $issue135ServiceCoreSha256) {
            throw 'Issue 135 source-built service core hash changed.'
        }
        if ($issue135RecoveryCoreSha256 -ceq $issue135ServiceCoreSha256) {
            throw 'Issue 135 split-core preimages must have distinct pinned bytes.'
        }
        $programFilesCoreBytes = [byte[]]$issue135RecoveryCoreBytes258
        $serviceCoreBytes = [byte[]]$issue135ServiceCoreBytes
    }
    Write-PreflightTestFile -Path $programFilesPath -Bytes $programFilesCoreBytes -Protected:$Issue135ApplyCheck
    Write-PreflightTestFile -Path $serviceCorePath -Bytes $serviceCoreBytes -Protected:$Issue135ApplyCheck
    $programFilesBackup = Save-CvrCorePreimageBackup -Root $localRoot -Label 'program-files' -SourcePath $programFilesPath -ExpectedSha256 (Get-FileHash -LiteralPath $programFilesPath -Algorithm SHA256).Hash
    $serviceBackup = Save-CvrCorePreimageBackup -Root $localRoot -Label 'service' -SourcePath $serviceCorePath -ExpectedSha256 (Get-FileHash -LiteralPath $serviceCorePath -Algorithm SHA256).Hash
    $programFilesSha = (Get-FileHash -LiteralPath $programFilesPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $serviceSha = (Get-FileHash -LiteralPath $serviceCorePath -Algorithm SHA256).Hash.ToLowerInvariant()

    $expectedPins = [ordered]@{
        gui258 = (Get-FileHash -LiteralPath $pinPaths.gui258 -Algorithm SHA256).Hash.ToLowerInvariant()
        serviceExe258 = (Get-FileHash -LiteralPath $pinPaths.serviceExe258 -Algorithm SHA256).Hash.ToLowerInvariant()
        programFilesCore = $programFilesSha
        serviceCore = $serviceSha
        candidateCore = (Get-FileHash -LiteralPath $pinPaths.candidateCore -Algorithm SHA256).Hash.ToLowerInvariant()
        updateInstaller = (Get-FileHash -LiteralPath $pinPaths.updateInstaller -Algorithm SHA256).Hash.ToLowerInvariant()
        updateHelper = (Get-FileHash -LiteralPath $pinPaths.updateHelper -Algorithm SHA256).Hash.ToLowerInvariant()
        recoveryInstaller = (Get-FileHash -LiteralPath $pinPaths.recoveryInstaller -Algorithm SHA256).Hash.ToLowerInvariant()
        recoveryHelper = (Get-FileHash -LiteralPath $pinPaths.recoveryHelper -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $runtimeProbeServerRoot = Join-Path $fixtureRoot 'runtime-probe-server'
    New-PreflightTestDirectory $runtimeProbeServerRoot
    $runtimeProbeServerScript = Join-Path $runtimeProbeServerRoot 'server.ps1'
    $runtimeProbeServiceScript = Join-Path $runtimeProbeServerRoot 'service.ps1'
    $runtimeProbeServerSource = @'
param(
    [Parameter(Mandatory=$true)][ValidateSet('Core','Sentinel')][string]$Role,
    [Parameter(Mandatory=$true)][string]$PortsPath,
    [Parameter(Mandatory=$true)][string]$StopPath,
    [Parameter(Mandatory=$true)][string]$HttpCountPath,
    [Parameter(Mandatory=$true)][string]$DnsCountPath,
    [Parameter(Mandatory=$true)][string]$Challenge,
    [Parameter(Mandatory=$true)][string]$NoDnsResponsePath,
    [string]$ExpectedTarget = '',
    [string]$ExpectedHoldHeadersTarget = '',
    [string]$ClientClosedPath = '',
    [string]$TargetMatchPath = '',
    [string]$ChallengeMatchPath = ''
)
$ErrorActionPreference = 'Stop'
$tcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
try {
    $tcp.Start()
    $ports = [PSCustomObject]@{
        pid = [int]$PID
        tcpPort = [int]$tcp.LocalEndpoint.Port
        udpPort = [int]$udp.Client.LocalEndPoint.Port
    }
    [IO.File]::WriteAllText($PortsPath,(ConvertTo-Json -InputObject $ports -Compress),[Text.UTF8Encoding]::new($false))
    $httpCount = 0
    $dnsCount = 0
    while (-not (Test-Path -LiteralPath $StopPath)) {
        if ($tcp.Pending()) {
            $client = $tcp.AcceptTcpClient()
            try {
                $stream = $client.GetStream()
                $stream.ReadTimeout = 1500
                $header = [Collections.Generic.List[byte]]::new()
                while ($header.Count -lt 8192) {
                    $next = $stream.ReadByte()
                    if ($next -lt 0) { break }
                    $header.Add([byte]$next)
                    $n = $header.Count
                    if ($n -ge 4 -and $header[$n-4] -eq 13 -and $header[$n-3] -eq 10 -and $header[$n-2] -eq 13 -and $header[$n-1] -eq 10) { break }
                }
                $headerText = [Text.Encoding]::ASCII.GetString($header.ToArray())
                if ($Role -ceq 'Core') {
                    $expectedHeader = '(?im)^X-CVR-Probe-Challenge:\s*' + [regex]::Escape($Challenge) + '\s*$'
                    $requestLine = [regex]::Split($headerText, '\r\n', 2)[0]
                    $expectedRequestLine = 'GET ' + $ExpectedTarget + ' HTTP/1.1'
                    $requestLineMatches = [bool]($requestLine -ceq $expectedRequestLine)
                    $challengeMatches = [bool]($headerText -cmatch $expectedHeader)
                    $holdHeadersRequestLine = 'GET ' + $ExpectedHoldHeadersTarget + ' HTTP/1.1'
                    $holdHeaders = [bool]($ExpectedHoldHeadersTarget -and ($requestLine -ceq $holdHeadersRequestLine) -and $challengeMatches)
                    if ($TargetMatchPath) { [IO.File]::WriteAllText($TargetMatchPath,$requestLineMatches.ToString().ToLowerInvariant(),[Text.UTF8Encoding]::new($false)) }
                    if ($ChallengeMatchPath) { [IO.File]::WriteAllText($ChallengeMatchPath,$challengeMatches.ToString().ToLowerInvariant(),[Text.UTF8Encoding]::new($false)) }
                    if ($requestLineMatches -and $challengeMatches) { $body = 'core-probe:' + $Challenge } else { $body = 'core-invalid-request' }
                    $httpCount++
                    [IO.File]::WriteAllText($HttpCountPath,[string]$httpCount,[Text.UTF8Encoding]::new($false))
                } else {
                    $body = 'direct-sentinel'
                    $httpCount++
                    [IO.File]::WriteAllText($HttpCountPath,[string]$httpCount,[Text.UTF8Encoding]::new($false))
                }
                if ($holdHeaders) {
                    $stream.ReadTimeout = 45000
                    $clientClosed = $false
                    try {
                        $clientClosed = ($stream.ReadByte() -lt 0)
                    } catch [Net.Sockets.SocketException] {
                        $clientClosed = ($_.Exception.SocketErrorCode -in @(
                            [Net.Sockets.SocketError]::ConnectionReset,
                            [Net.Sockets.SocketError]::ConnectionAborted
                        ))
                    } catch [IO.IOException] {
                        $socketFailure = $_.Exception.GetBaseException()
                        $clientClosed = (
                            $socketFailure -is [Net.Sockets.SocketException] -and
                            $socketFailure.SocketErrorCode -in @(
                                [Net.Sockets.SocketError]::ConnectionReset,
                                [Net.Sockets.SocketError]::ConnectionAborted
                            )
                        )
                    }
                    if ($ClientClosedPath) {
                        $closedObservation = [PSCustomObject]@{ closed = [bool]$clientClosed }
                        [IO.File]::WriteAllText($ClientClosedPath,(ConvertTo-Json -InputObject $closedObservation -Compress),[Text.UTF8Encoding]::new($false))
                    }
                } else {
                    $bodyBytes = [Text.Encoding]::UTF8.GetBytes($body)
                    $lineBreak = [string]([char]13) + [string]([char]10)
                    $responseText = 'HTTP/1.1 200 OK' + $lineBreak + 'Content-Type: text/plain' + $lineBreak + 'Content-Length: ' + [string]$bodyBytes.Length + $lineBreak + 'Connection: close' + $lineBreak + $lineBreak
                    $responseHeader = [Text.Encoding]::ASCII.GetBytes($responseText)
                    $stream.Write($responseHeader,0,$responseHeader.Length)
                    $stream.Write($bodyBytes,0,$bodyBytes.Length)
                    $stream.Flush()
                }
            } finally {
                $client.Dispose()
            }
        }
        if ($udp.Available -gt 0) {
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $query = $udp.Receive([ref]$remote)
            $dnsCount++
            [IO.File]::WriteAllText($DnsCountPath,[string]$dnsCount,[Text.UTF8Encoding]::new($false))
            $questionEnd = 12
            while ($questionEnd -lt $query.Length -and $query[$questionEnd] -ne 0) {
                $labelLength = [int]$query[$questionEnd]
                if ($labelLength -gt 63 -or $questionEnd + $labelLength -ge $query.Length) { break }
                $questionEnd += 1 + $labelLength
            }
            $questionEnd += 5
            if ($query.Length -ge 2 -and $questionEnd -le $query.Length -and
                -not ($Role -ceq 'Core' -and (Test-Path -LiteralPath $NoDnsResponsePath))) {
                $answer = [Collections.Generic.List[byte]]::new()
                $answer.Add($query[0]); $answer.Add($query[1])
                foreach ($value in @([byte]129,[byte]128,[byte]0,[byte]1,[byte]0,[byte]1,[byte]0,[byte]0,[byte]0,[byte]0)) { $answer.Add($value) }
                for ($index=12; $index -lt $questionEnd; $index++) { $answer.Add($query[$index]) }
                foreach ($value in @([byte]192,[byte]12,[byte]0,[byte]1,[byte]0,[byte]1,[byte]0,[byte]0,[byte]0,[byte]30,[byte]0,[byte]4)) { $answer.Add($value) }
                if ($Role -ceq 'Core') { foreach ($value in @([byte]198,[byte]51,[byte]100,[byte]7)) { $answer.Add($value) } }
                else { foreach ($value in @([byte]198,[byte]51,[byte]100,[byte]8)) { $answer.Add($value) } }
                $answerBytes = [byte[]]$answer.ToArray()
                $null = $udp.Send($answerBytes,$answerBytes.Length,$remote)
            }
        }
        Start-Sleep -Milliseconds 10
    }
} finally {
    $tcp.Stop()
    $udp.Dispose()
}
'@
    $runtimeProbeServiceSource = @'
param(
    [Parameter(Mandatory=$true)][string]$PowerShellPath,
    [Parameter(Mandatory=$true)][string]$ServerPath,
    [Parameter(Mandatory=$true)][string]$PortsPath,
    [Parameter(Mandatory=$true)][string]$StopPath,
    [Parameter(Mandatory=$true)][string]$HttpCountPath,
    [Parameter(Mandatory=$true)][string]$DnsCountPath,
    [Parameter(Mandatory=$true)][string]$Challenge,
    [Parameter(Mandatory=$true)][string]$NoDnsResponsePath,
    [Parameter(Mandatory=$true)][string]$ChildPidPath,
    [Parameter(Mandatory=$true)][string]$ExpectedTarget,
    [Parameter(Mandatory=$true)][string]$ExpectedHoldHeadersTarget,
    [Parameter(Mandatory=$true)][string]$ClientClosedPath,
    [Parameter(Mandatory=$true)][string]$TargetMatchPath,
    [Parameter(Mandatory=$true)][string]$ChallengeMatchPath
)
$ErrorActionPreference = 'Stop'
function Quote-Arg([string]$Value) {
    if ($Value.Contains('"')) { throw 'Unsafe synthetic argument.' }
    return '"' + $Value + '"'
}
$parts = @(
    '-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File', (Quote-Arg $ServerPath),
    '-Role','Core','-PortsPath',(Quote-Arg $PortsPath),'-StopPath',(Quote-Arg $StopPath),
    '-HttpCountPath',(Quote-Arg $HttpCountPath),'-DnsCountPath',(Quote-Arg $DnsCountPath),
    '-Challenge',(Quote-Arg $Challenge),'-NoDnsResponsePath',(Quote-Arg $NoDnsResponsePath),
    '-ExpectedTarget',(Quote-Arg $ExpectedTarget),
    '-ExpectedHoldHeadersTarget',(Quote-Arg $ExpectedHoldHeadersTarget),'-ClientClosedPath',(Quote-Arg $ClientClosedPath),
    '-TargetMatchPath',(Quote-Arg $TargetMatchPath),'-ChallengeMatchPath',(Quote-Arg $ChallengeMatchPath)
)
$startInfo = New-Object System.Diagnostics.ProcessStartInfo
$startInfo.FileName = $PowerShellPath
$startInfo.Arguments = $parts -join ' '
$startInfo.WorkingDirectory = [IO.Path]::GetTempPath()
$startInfo.UseShellExecute = $false
$startInfo.CreateNoWindow = $true
$child = [System.Diagnostics.Process]::Start($startInfo)
if (-not $child) { throw 'Synthetic service child did not start.' }
[IO.File]::WriteAllText($ChildPidPath,[string]$child.Id,[Text.UTF8Encoding]::new($false))
$child.WaitForExit()
exit $child.ExitCode
'@
    Write-PreflightTestFile -Path $runtimeProbeServerScript -Bytes ([Text.UTF8Encoding]::new($false).GetBytes($runtimeProbeServerSource)) -Protected
    Write-PreflightTestFile -Path $runtimeProbeServiceScript -Bytes ([Text.UTF8Encoding]::new($false).GetBytes($runtimeProbeServiceSource)) -Protected

    $runtimeProbePowerShellPath = [IO.Path]::GetFullPath($runtimeProbePowerShellPath)
    $runtimeProbeChallenge = [Guid]::NewGuid().ToString('N')
    $sentinelPortsPath = Join-Path $runtimeProbeServerRoot 'sentinel-ports.json'
    $sentinelStopPath = Join-Path $runtimeProbeServerRoot 'sentinel-stop'
    $sentinelHttpCountPath = Join-Path $runtimeProbeServerRoot 'sentinel-http-count.txt'
    $sentinelDnsCountPath = Join-Path $runtimeProbeServerRoot 'sentinel-dns-count.txt'
    $noDnsResponsePath = Join-Path $runtimeProbeServerRoot 'suppress-core-dns'
    $corePortsPath = Join-Path $runtimeProbeServerRoot 'core-ports.json'
    $coreStopPath = Join-Path $runtimeProbeServerRoot 'core-stop'
    $coreHttpCountPath = Join-Path $runtimeProbeServerRoot 'core-http-count.txt'
    $coreDnsCountPath = Join-Path $runtimeProbeServerRoot 'core-dns-count.txt'
    $corePidPath = Join-Path $runtimeProbeServerRoot 'core-pid.txt'
    $coreTargetMatchPath = Join-Path $runtimeProbeServerRoot 'core-target-match.txt'
    $coreChallengeMatchPath = Join-Path $runtimeProbeServerRoot 'core-challenge-match.txt'
    $coreClientClosedPath = Join-Path $runtimeProbeServerRoot 'core-client-closed.json'
    $runtimeProbeStopPaths = @($coreStopPath,$sentinelStopPath)
    foreach ($countPath in @($coreHttpCountPath,$coreDnsCountPath,$sentinelHttpCountPath,$sentinelDnsCountPath)) {
        [IO.File]::WriteAllText($countPath,'0',[Text.UTF8Encoding]::new($false))
    }
    Write-PreflightTestFile -Path $coreTargetMatchPath -Bytes ([Text.Encoding]::ASCII.GetBytes('not-observed')) -Protected
    Write-PreflightTestFile -Path $coreChallengeMatchPath -Bytes ([Text.Encoding]::ASCII.GetBytes('not-observed')) -Protected
    $sentinelProcess = Start-PreflightRuntimeProbeProcess -PowerShellPath $runtimeProbePowerShellPath -ScriptPath $runtimeProbeServerScript -ScriptArguments @(
        '-Role','Sentinel','-PortsPath',$sentinelPortsPath,'-StopPath',$sentinelStopPath,
        '-HttpCountPath',$sentinelHttpCountPath,'-DnsCountPath',$sentinelDnsCountPath,
        '-Challenge',$runtimeProbeChallenge,'-NoDnsResponsePath',$noDnsResponsePath
    )
    $null = $runtimeProbeProcesses.Add($sentinelProcess)
    $sentinelPorts = Wait-PreflightRuntimeProbeJson -Path $sentinelPortsPath -Primary $sentinelProcess -TimeoutSeconds 10
    $holdHeadersTarget = ('http://probe.invalid:{0}/hold-headers' -f [int]$sentinelPorts.tcpPort)
    $serviceProcess = Start-PreflightRuntimeProbeProcess -PowerShellPath $runtimeProbePowerShellPath -ScriptPath $runtimeProbeServiceScript -ScriptArguments @(
        '-PowerShellPath',$runtimeProbePowerShellPath,'-ServerPath',$runtimeProbeServerScript,
        '-PortsPath',$corePortsPath,'-StopPath',$coreStopPath,'-HttpCountPath',$coreHttpCountPath,
        '-DnsCountPath',$coreDnsCountPath,'-Challenge',$runtimeProbeChallenge,
        '-NoDnsResponsePath',$noDnsResponsePath,'-ChildPidPath',$corePidPath,
        '-ExpectedTarget',('http://probe.invalid:{0}/direct-sentinel' -f [int]$sentinelPorts.tcpPort),
        '-ExpectedHoldHeadersTarget',$holdHeadersTarget,'-ClientClosedPath',$coreClientClosedPath,
        '-TargetMatchPath',$coreTargetMatchPath,'-ChallengeMatchPath',$coreChallengeMatchPath
    )
    $null = $runtimeProbeProcesses.Add($serviceProcess)
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while (-not (Test-Path -LiteralPath $corePidPath -PathType Leaf) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
    if (-not (Test-Path -LiteralPath $corePidPath -PathType Leaf)) { throw 'Synthetic service child identity was not written.' }
    $serviceChildPid = [int][IO.File]::ReadAllText($corePidPath)
    $coreProcess = [System.Diagnostics.Process]::GetProcessById($serviceChildPid)
    $null = $runtimeProbeProcesses.Add($coreProcess)
    $corePorts = Wait-PreflightRuntimeProbeJson -Path $corePortsPath -Primary $serviceProcess -TimeoutSeconds 10
    if ($serviceChildPid -ne [int]$corePorts.pid) { throw 'Synthetic service child identity does not match listener owner.' }
    $serviceEvidence = Get-PreflightRuntimeProbeProcessEvidence -ProcessId $serviceProcess.Id
    $coreEvidence = Get-PreflightRuntimeProbeProcessEvidence -ProcessId $serviceChildPid
    Assert-PreflightTest ($coreEvidence.parentProcessId -eq $serviceEvidence.processId) 'Synthetic core process is not a child of the service process.'
    $candidateCoreSha = (Get-FileHash -LiteralPath $pinPaths.candidateCore -Algorithm SHA256).Hash.ToLowerInvariant()
    $candidateServiceSha = (Get-FileHash -LiteralPath $runtimeProbePowerShellPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-PreflightTest ($candidateCoreSha -ceq $coreEvidence.sha256 -and $candidateServiceSha -ceq $serviceEvidence.sha256) 'Synthetic process images do not match the staged candidate/test executable hashes.'
    $expectedBody = [Text.Encoding]::UTF8.GetBytes('core-probe:' + $runtimeProbeChallenge)
    $expectedBodySha = Get-CvrByteArraySha256 -Bytes $expectedBody
    $probeRequest = [ordered]@{
        schemaVersion = 1
        challenge = $runtimeProbeChallenge
        candidateCoreSha256 = $candidateCoreSha
        candidateGuiSha256 = $expectedPins.gui258
        candidateServiceExeSha256 = $candidateServiceSha
        service = [ordered]@{
            processId = $serviceEvidence.processId
            imagePath = $serviceEvidence.imagePath
            imageName = $serviceEvidence.imageName
            sha256 = $serviceEvidence.sha256
            ownerSid = $serviceEvidence.ownerSid
            aclSha256 = $serviceEvidence.aclSha256
        }
        core = [ordered]@{
            processId = $coreEvidence.processId
            imagePath = $coreEvidence.imagePath
            imageName = $coreEvidence.imageName
            sha256 = $coreEvidence.sha256
            aclSha256 = $coreEvidence.aclSha256
        }
        probes = @(
            [ordered]@{
                protocol = 'dns'
                address = '127.0.0.1'
                port = [int]$corePorts.udpPort
                questionName = 'probe.invalid'
                expectedAddress = '198.51.100.7'
                timeoutMs = 1000
            },
            [ordered]@{
                protocol = 'http'
                proxyAddress = '127.0.0.1'
                proxyPort = [int]$corePorts.tcpPort
                url = ('http://probe.invalid:{0}/direct-sentinel' -f [int]$sentinelPorts.tcpPort)
                expectedStatus = 200
                expectedBodySha256 = $expectedBodySha
                timeoutMs = 3000
            }
        )
    }
    $stagedProbePath = Join-Path $networkLabStageRoot 'windows_idle_runtime_probes.ps1'
    function Invoke-PreflightRuntimeProbeCase([string]$Name,[object]$Request) {
        $requestPath = Join-Path $localRoot ('runtime-probe-' + [Guid]::NewGuid().ToString('N') + '.json')
        $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes((ConvertTo-Json -InputObject $Request -Depth 10 -Compress -ErrorAction Stop))
        Write-PreflightTestFile -Path $requestPath -Bytes $bytes -Protected
        try {
            $arguments = @('-Mode','Probe','-ExpectedStageRoot',$stageRoot,'-ExpectedPackageManifestSha256',$manifestSha256,'-RequestPath',$requestPath)
            $result = Invoke-PreflightTestCommand -ScriptPath $stagedProbePath -ScriptArguments $arguments -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 45 -CaseName ('runtime-probe-' + $Name)
            Assert-PreflightTest (
                $result.StdOut -notmatch [regex]::Escape($fixtureRoot) -and
                $result.StdErr -notmatch [regex]::Escape($fixtureRoot) -and
                $result.StdOut -notmatch '127\.0\.0\.1|probe\.invalid|direct-sentinel' -and
                $result.StdErr -notmatch '127\.0\.0\.1|probe\.invalid|direct-sentinel'
            ) ('Runtime probe result disclosed fixture endpoint data for case ' + $Name + '.')
            return $result
        } finally {
            if ($script:preflightChildTreeStopUnconfirmed) {
                Write-Host 'STCVRC_PREFLIGHT_CHILD_CLEANUP request_state=preserved reason=tree-stop-unconfirmed'
            } else {
                Remove-Item -LiteralPath $requestPath -Force -ErrorAction Stop
            }
        }
    }
    function Get-PreflightRuntimeProbeCounterSnapshot {
        return [PSCustomObject]@{
            coreHttp = [int][IO.File]::ReadAllText($coreHttpCountPath)
            sentinelHttp = [int][IO.File]::ReadAllText($sentinelHttpCountPath)
            coreDns = [int][IO.File]::ReadAllText($coreDnsCountPath)
            sentinelDns = [int][IO.File]::ReadAllText($sentinelDnsCountPath)
        }
    }
    function Get-PreflightRuntimeProbeCounterDelta([object]$Before,[object]$After,[string]$Name) {
        return ([int]$After.$Name - [int]$Before.$Name)
    }
    function Format-PreflightRuntimeProbeCounterDelta([int]$Delta) {
        if ($Delta -ge 0 -and $Delta -le 10) { return [string]$Delta }
        return 'unknown'
    }
    function Read-PreflightRuntimeProbeMatch([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'not-observed' }
        $value = [IO.File]::ReadAllText($Path).Trim()
        if ($value -cin @('true','false')) { return $value }
        return 'not-observed'
    }
    function Get-PreflightRuntimeProbeHttpPhase([string]$StandardError) {
        $matches = [regex]::Matches($StandardError,'(?m)^CVR_RUNTIME_PROBE_HTTP_PHASE=(proxy-bypass|assembly-load|handler-setup|request-setup|send-wait|send-result|response-headers|stream-open|stream-result|body-read|body-size|body-digest|listener-recheck|verified)\r?$')
        if ($matches.Count -ne 1) { return 'unknown' }
        return [string]$matches[0].Groups[1].Value
    }
    $probeTargetPaths = @($pinPaths.Values) + @($programFilesPath,$serviceCorePath,$guiPath,$serviceExePath,$manifestPath,$stagedProbePath,$runtimeProbeServiceManifestPath)
    $probeTargetSnapshot = Get-PreflightTestSnapshot -Paths $probeTargetPaths
    $probeOutputCountsBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Write-Output 'idle-preflight-fixture: before-core-owned-runtime-probes'
    $loopbackBypassRequest = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $probeRequest -Depth 10 -Compress) -ErrorAction Stop
    $loopbackBypassRequest.probes[1].url = ('http://127.0.0.1:{0}/direct-sentinel' -f [int]$sentinelPorts.tcpPort)
    $loopbackCountsBefore = Get-PreflightRuntimeProbeCounterSnapshot
    $loopbackBypass = Invoke-PreflightRuntimeProbeCase -Name 'loopback-http-bypass-refusal' -Request $loopbackBypassRequest
    $loopbackCountsAfter = Get-PreflightRuntimeProbeCounterSnapshot
    $loopbackPhase = Get-PreflightRuntimeProbeHttpPhase -StandardError ([string]$loopbackBypass.StdErr)
    Assert-PreflightTest (
        $loopbackBypass.ExitCode -eq 1 -and
        [string]$loopbackBypass.Document.status -ceq 'FAIL' -and
        [string]$loopbackBypass.Document.reason -ceq 'http-response' -and
        [int]$loopbackBypass.Document.exitCode -eq 1 -and
        [bool]$loopbackBypass.Document.timedOut -eq $false -and
        $loopbackPhase -ceq 'proxy-bypass'
    ) 'Loopback proxy bypass was not refused before issuing HTTP traffic.'
    Assert-PreflightTest (
        (Get-PreflightRuntimeProbeCounterDelta $loopbackCountsBefore $loopbackCountsAfter 'coreDns') -eq 1 -and
        (Get-PreflightRuntimeProbeCounterDelta $loopbackCountsBefore $loopbackCountsAfter 'sentinelDns') -eq 0 -and
        (Get-PreflightRuntimeProbeCounterDelta $loopbackCountsBefore $loopbackCountsAfter 'coreHttp') -eq 0 -and
        (Get-PreflightRuntimeProbeCounterDelta $loopbackCountsBefore $loopbackCountsAfter 'sentinelHttp') -eq 0
    ) 'Loopback bypass must run owned DNS first, then refuse HTTP before contacting either listener.'
    Write-Output 'idle-preflight-fixture: loopback-proxy-bypass-refusal-passed'

    $probePositiveCountsBefore = Get-PreflightRuntimeProbeCounterSnapshot
    $probePositive = Invoke-PreflightRuntimeProbeCase -Name 'positive-explicit-core-binding' -Request $probeRequest
    $probePositiveCountsAfter = Get-PreflightRuntimeProbeCounterSnapshot
    $probePositiveDoc = $probePositive.Document
    $probeCoreDnsDelta = Get-PreflightRuntimeProbeCounterDelta $probePositiveCountsBefore $probePositiveCountsAfter 'coreDns'
    $probeSentinelDnsDelta = Get-PreflightRuntimeProbeCounterDelta $probePositiveCountsBefore $probePositiveCountsAfter 'sentinelDns'
    $probeCoreHttpDelta = Get-PreflightRuntimeProbeCounterDelta $probePositiveCountsBefore $probePositiveCountsAfter 'coreHttp'
    $probeSentinelHttpDelta = Get-PreflightRuntimeProbeCounterDelta $probePositiveCountsBefore $probePositiveCountsAfter 'sentinelHttp'
    $requestLineMatch = Read-PreflightRuntimeProbeMatch $coreTargetMatchPath
    $challengeMatch = Read-PreflightRuntimeProbeMatch $coreChallengeMatchPath
    $diagnosticStatus = 'unknown'
    $diagnosticReason = 'unknown'
    $diagnosticPhase = Get-PreflightRuntimeProbeHttpPhase -StandardError ([string]$probePositive.StdErr)
    $diagnosticReceiptExit = 'unknown'
    $diagnosticProcessExit = 'unknown'
    $diagnosticTimedOut = 'unknown'
    $diagnosticProbeCount = 'absent'
    if ($probePositiveDoc -is [PSCustomObject]) {
        if ([string]$probePositiveDoc.status -cin @('PASS','FAIL')) { $diagnosticStatus = [string]$probePositiveDoc.status }
        if ([string]$probePositiveDoc.reason -cin @('verified','stage-binding','input-protection','process-identity','listener-owner','input-invalid','dns-timeout','dns-response','http-timeout','http-response','internal')) {
            $diagnosticReason = [string]$probePositiveDoc.reason
        }
        $receiptExit = $probePositiveDoc.PSObject.Properties['exitCode']
        if ($receiptExit -and ($receiptExit.Value -is [int] -or $receiptExit.Value -is [long]) -and
            [long]$receiptExit.Value -ge 0 -and [long]$receiptExit.Value -le 999) {
            $diagnosticReceiptExit = [string]$receiptExit.Value
        }
        $timedOutProperty = $probePositiveDoc.PSObject.Properties['timedOut']
        if ($timedOutProperty -and $timedOutProperty.Value -is [bool]) {
            $diagnosticTimedOut = $timedOutProperty.Value.ToString().ToLowerInvariant()
        }
        $probesProperty = $probePositiveDoc.PSObject.Properties['probes']
        if ($probesProperty) {
            $count = @($probesProperty.Value).Count
            if ($count -ge 0 -and $count -le 2) { $diagnosticProbeCount = [string]$count }
        }
    }
    if (($probePositive.ExitCode -is [int] -or $probePositive.ExitCode -is [long]) -and
        [long]$probePositive.ExitCode -ge 0 -and [long]$probePositive.ExitCode -le 999) {
        $diagnosticProcessExit = [string]$probePositive.ExitCode
    }
    Write-Output ('runtime-probe-diagnostic status={0} reason={1} phase={2} receiptExit={3} processExit={4} timedOut={5} probeCount={6} coreDnsDelta={7} sentinelDnsDelta={8} coreHttpDelta={9} sentinelHttpDelta={10} requestLineMatch={11} challengeMatch={12}' -f
        $diagnosticStatus,$diagnosticReason,$diagnosticPhase,$diagnosticReceiptExit,$diagnosticProcessExit,$diagnosticTimedOut,$diagnosticProbeCount,
        (Format-PreflightRuntimeProbeCounterDelta $probeCoreDnsDelta),(Format-PreflightRuntimeProbeCounterDelta $probeSentinelDnsDelta),
        (Format-PreflightRuntimeProbeCounterDelta $probeCoreHttpDelta),(Format-PreflightRuntimeProbeCounterDelta $probeSentinelHttpDelta),
        $requestLineMatch,$challengeMatch)
    Assert-PreflightTest (
        $probePositive.ExitCode -eq 0 -and
        [string]$probePositiveDoc.status -ceq 'PASS' -and
        [string]$probePositiveDoc.reason -ceq 'verified' -and
        [int]$probePositiveDoc.exitCode -eq 0 -and
        [string]$probePositiveDoc.candidateGuiSha256 -ceq $expectedPins.gui258 -and
        [string]$probePositiveDoc.candidateServiceExeSha256 -ceq $candidateServiceSha -and
        @($probePositiveDoc.probes).Count -eq 2 -and
        [string]$probePositiveDoc.probes[0].protocol -ceq 'dns' -and
        [bool]$probePositiveDoc.probes[0].passed -and
        [int]$probePositiveDoc.probes[0].processId -eq $coreEvidence.processId -and
        [int]$probePositiveDoc.probes[0].listenerOwnerPid -eq $coreEvidence.processId -and
        [string]$probePositiveDoc.probes[0].coreSha256 -ceq $candidateCoreSha -and
        [string]$probePositiveDoc.probes[1].protocol -ceq 'http' -and
        [bool]$probePositiveDoc.probes[1].passed -and
        [int]$probePositiveDoc.probes[1].processId -eq $coreEvidence.processId -and
        [int]$probePositiveDoc.probes[1].listenerOwnerPid -eq $coreEvidence.processId -and
        [string]$probePositiveDoc.probes[1].coreSha256 -ceq $candidateCoreSha -and
        [string]$probePositiveDoc.probes[1].route -ceq 'explicit-core-proxy' -and
        $requestLineMatch -ceq 'true' -and
        $challengeMatch -ceq 'true'
    ) 'Core-owned DNS/explicit proxy probe did not return process-bound PASS evidence.'
    Assert-PreflightTest (
        $probeCoreDnsDelta -eq 1 -and $probeSentinelDnsDelta -eq 0 -and
        $probeCoreHttpDelta -eq 1 -and $probeSentinelHttpDelta -eq 0
    ) 'Positive core-owned probes must produce one owned DNS and HTTP exchange and no sentinel traffic.'
    Write-Output 'idle-preflight-fixture: core-owned-probe-positive-passed'

    $wrongServiceStagePin = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $probeRequest -Depth 10 -Compress) -ErrorAction Stop
    $wrongServiceStagePin.candidateServiceExeSha256 = [string]$expectedPins.updateHelper
    $wrongServicePinCountsBefore = Get-PreflightRuntimeProbeCounterSnapshot
    $wrongServicePinResult = Invoke-PreflightRuntimeProbeCase -Name 'wrong-service-stage-pin' -Request $wrongServiceStagePin
    $wrongServicePinCountsAfter = Get-PreflightRuntimeProbeCounterSnapshot
    Assert-PreflightTest ($wrongServicePinResult.ExitCode -eq 1 -and [string]$wrongServicePinResult.Document.status -ceq 'FAIL' -and [string]$wrongServicePinResult.Document.reason -ceq 'stage-binding') 'Service image hash not bound to the stage manifest did not fail closed.'
    Assert-PreflightTest (
        (Get-PreflightRuntimeProbeCounterDelta $wrongServicePinCountsBefore $wrongServicePinCountsAfter 'coreHttp') -eq 0 -and
        (Get-PreflightRuntimeProbeCounterDelta $wrongServicePinCountsBefore $wrongServicePinCountsAfter 'sentinelHttp') -eq 0 -and
        (Get-PreflightRuntimeProbeCounterDelta $wrongServicePinCountsBefore $wrongServicePinCountsAfter 'coreDns') -eq 0 -and
        (Get-PreflightRuntimeProbeCounterDelta $wrongServicePinCountsBefore $wrongServicePinCountsAfter 'sentinelDns') -eq 0
    ) 'Wrong service stage pin reached a network listener.'

    $wrongHttpOwner = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $probeRequest -Depth 10 -Compress) -ErrorAction Stop
    $wrongHttpOwner.probes[1].proxyPort = [int]$sentinelPorts.tcpPort
    $wrongHttpResult = Invoke-PreflightRuntimeProbeCase -Name 'wrong-http-owner' -Request $wrongHttpOwner
    Assert-PreflightTest ($wrongHttpResult.ExitCode -eq 1 -and [string]$wrongHttpResult.Document.status -ceq 'FAIL' -and [string]$wrongHttpResult.Document.reason -ceq 'listener-owner') 'Wrong-owner HTTP listener did not fail closed.'
    Assert-PreflightTest ([int][IO.File]::ReadAllText($sentinelHttpCountPath) -eq 0) 'Wrong-owner HTTP listener received traffic before ownership refusal.'

    $wrongDnsOwner = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $probeRequest -Depth 10 -Compress) -ErrorAction Stop
    $wrongDnsOwner.probes[0].port = [int]$sentinelPorts.udpPort
    $wrongDnsResult = Invoke-PreflightRuntimeProbeCase -Name 'wrong-dns-owner' -Request $wrongDnsOwner
    Assert-PreflightTest ($wrongDnsResult.ExitCode -eq 1 -and [string]$wrongDnsResult.Document.status -ceq 'FAIL' -and [string]$wrongDnsResult.Document.reason -ceq 'listener-owner') 'Wrong-owner DNS listener did not fail closed.'
    Assert-PreflightTest ([int][IO.File]::ReadAllText($sentinelDnsCountPath) -eq 0) 'Wrong-owner DNS listener received traffic before ownership refusal.'

    [IO.File]::WriteAllText($noDnsResponsePath,'hold',[Text.UTF8Encoding]::new($false))
    $dnsTimeout = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $probeRequest -Depth 10 -Compress) -ErrorAction Stop
    $dnsTimeout.probes[0].timeoutMs = 250
    $timeoutResult = Invoke-PreflightRuntimeProbeCase -Name 'bounded-dns-timeout' -Request $dnsTimeout
    Remove-Item -LiteralPath $noDnsResponsePath -Force -ErrorAction Stop
    Assert-PreflightTest ($timeoutResult.ExitCode -eq 1 -and [string]$timeoutResult.Document.status -ceq 'FAIL' -and [string]$timeoutResult.Document.reason -ceq 'dns-timeout' -and $timeoutResult.Document.timedOut -ceq $true) 'DNS probe did not report its bounded timeout as failure.'
    Assert-PreflightTestSnapshot $probeTargetSnapshot $probeTargetPaths
    Assert-CaptureOperatorNoOutput -Before $probeOutputCountsBefore -After (Get-CaptureOperatorOutputCounts -LocalRoot $localRoot) -Reason 'runtime network probes'
    Write-Output 'idle-preflight-fixture: wrong-owner-direct-sentinel-and-timeout-cases-passed'
    $deadlineTokens = $null
    $deadlineParseErrors = $null
    $deadlineProbeAst = [System.Management.Automation.Language.Parser]::ParseFile(
        $stagedProbePath,
        [ref]$deadlineTokens,
        [ref]$deadlineParseErrors
    )
    Assert-PreflightTest ($deadlineParseErrors.Count -eq 0) 'Staged runtime probe source did not parse for its internal reader fixture.'
    $deadlineFunctionAsts = @($deadlineProbeAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            [string]$node.Name -cin @('Stop-CvrRuntimeProbe','Get-CvrRuntimeProbeSha256','Assert-CvrRuntimeProbeDeadline','Wait-CvrRuntimeProbeTask','Read-CvrRuntimeProbeBody','New-CvrRuntimeProbeHttpSuccess')
    }, $true))
    $deadlineFunctionTexts = @{}
    foreach ($deadlineFunctionAst in $deadlineFunctionAsts) {
        $deadlineFunctionTexts[[string]$deadlineFunctionAst.Name] = [string]$deadlineFunctionAst.Extent.Text
    }
    Assert-PreflightTest (
        $deadlineFunctionTexts.Count -eq 6 -and
        $deadlineFunctionTexts.ContainsKey('Stop-CvrRuntimeProbe') -and
        $deadlineFunctionTexts.ContainsKey('Get-CvrRuntimeProbeSha256') -and
        $deadlineFunctionTexts.ContainsKey('Assert-CvrRuntimeProbeDeadline') -and
        $deadlineFunctionTexts.ContainsKey('Wait-CvrRuntimeProbeTask') -and
        $deadlineFunctionTexts.ContainsKey('Read-CvrRuntimeProbeBody') -and
        $deadlineFunctionTexts.ContainsKey('New-CvrRuntimeProbeHttpSuccess')
    ) 'Staged runtime probe deadline, body-reader, or success helpers were not found.'
    $deadlineInvokeAsts = @($deadlineProbeAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            [string]$node.Name -ceq 'Invoke-CvrRuntimeProbeHttp'
    }, $true))
    Assert-PreflightTest ($deadlineInvokeAsts.Count -eq 1) 'Staged full HTTP runtime probe function was not found.'
    $deadlineInvokeText = [string]$deadlineInvokeAsts[0].Extent.Text
    $listenerRecheckPosition = $deadlineInvokeText.LastIndexOf('Assert-CvrRuntimeProbeListener')
    $postOwnerDeadlinePosition = $deadlineInvokeText.LastIndexOf('Assert-CvrRuntimeProbeDeadline')
    $responseDisposePosition = $deadlineInvokeText.LastIndexOf('$response.Dispose()')
    $requestDisposePosition = $deadlineInvokeText.LastIndexOf('$request.Dispose()')
    $clientDisposePosition = $deadlineInvokeText.LastIndexOf('$client.Dispose()')
    $cancelPosition = $deadlineInvokeText.LastIndexOf('$cancel.Cancel()')
    $cancelDisposePosition = $deadlineInvokeText.LastIndexOf('$cancel.Dispose()')
    $resourceCleanupPosition = [Math]::Max([Math]::Max($responseDisposePosition,$requestDisposePosition),$clientDisposePosition)
    $successGuardPosition = $deadlineInvokeText.LastIndexOf('New-CvrRuntimeProbeHttpSuccess')
    $successAfterCleanup = (
        $listenerRecheckPosition -ge 0 -and
        $postOwnerDeadlinePosition -gt $listenerRecheckPosition -and
        $resourceCleanupPosition -ge 0 -and
        $cancelPosition -gt $resourceCleanupPosition -and
        $cancelDisposePosition -gt $cancelPosition -and
        $successGuardPosition -gt $cancelDisposePosition
    )
    Assert-PreflightTest $successAfterCleanup 'HTTP success guard must run after owner recheck and all resource and cancellation cleanup.'
    $deadlineReaderBody = @'
param($TestStream,[datetime]$TestDeadline,[Threading.CancellationTokenSource]$TestCancellation)
__STOP_FUNCTION__
__SHA_FUNCTION__
__ASSERT_FUNCTION__
__WAIT_FUNCTION__
__BODY_FUNCTION__
__SUCCESS_FUNCTION__
$readerResult = $null
$reason = 'none'
try {
    $readerResult = Read-CvrRuntimeProbeBody -Stream $TestStream -Deadline $TestDeadline -Cancellation $TestCancellation
} catch {
    $errorText = [string]$_.Exception.GetBaseException().Message
    if ($errorText -cmatch '^CVR_RUNTIME_PROBE:(http-timeout|http-response)$') { $reason = $Matches[1] }
    else { $reason = 'unexpected' }
}
$readCount = 0
$readCountProperty = $TestStream.PSObject.Properties['ReadCount']
if ($readCountProperty) { try { $readCount = [int]$readCountProperty.Value } catch {} }
return [PSCustomObject]@{
    Completed = ($null -ne $readerResult)
    TimedOut = ($reason -ceq 'http-timeout')
    CancellationRequested = [bool]$TestCancellation.IsCancellationRequested
    ReadCount = $readCount
    Position = [long]$TestStream.Position
}
'@
    $deadlineReaderBody = $deadlineReaderBody.Replace('__STOP_FUNCTION__',$deadlineFunctionTexts['Stop-CvrRuntimeProbe'])
    $deadlineReaderBody = $deadlineReaderBody.Replace('__SHA_FUNCTION__',$deadlineFunctionTexts['Get-CvrRuntimeProbeSha256'])
    $deadlineReaderBody = $deadlineReaderBody.Replace('__ASSERT_FUNCTION__',$deadlineFunctionTexts['Assert-CvrRuntimeProbeDeadline'])
    $deadlineReaderBody = $deadlineReaderBody.Replace('__WAIT_FUNCTION__',$deadlineFunctionTexts['Wait-CvrRuntimeProbeTask'])
    $deadlineReaderBody = $deadlineReaderBody.Replace('__BODY_FUNCTION__',$deadlineFunctionTexts['Read-CvrRuntimeProbeBody'])
    $deadlineReaderBody = $deadlineReaderBody.Replace('__SUCCESS_FUNCTION__',$deadlineFunctionTexts['New-CvrRuntimeProbeHttpSuccess'])
    $deadlineReaderScript = [scriptblock]::Create($deadlineReaderBody)
    $deadlineOperationBody = @'
param([datetime]$TestDeadline)
__STOP_FUNCTION__
__ASSERT_FUNCTION__
__WAIT_FUNCTION__
__SUCCESS_FUNCTION__
$completion = [Threading.Tasks.TaskCompletionSource[object]]::new()
$completion.SetResult([object]::new())
$taskCancellation = [Threading.CancellationTokenSource]::new()
$taskReturned = $false
$taskTimedOut = $false
try {
    $null = Wait-CvrRuntimeProbeTask -Task $completion.Task -Deadline $TestDeadline -Cancellation $taskCancellation
    $taskReturned = $true
} catch {
    $taskTimedOut = ([string]$_.Exception.GetBaseException().Message -ceq 'CVR_RUNTIME_PROBE:http-timeout')
}
$taskCancellation.Dispose()
$ownerCancellation = [Threading.CancellationTokenSource]::new()
$ownerTimedOut = $false
try {
    Assert-CvrRuntimeProbeDeadline -Deadline $TestDeadline -Cancellation $ownerCancellation
} catch {
    $ownerTimedOut = ([string]$_.Exception.GetBaseException().Message -ceq 'CVR_RUNTIME_PROBE:http-timeout')
}
$ownerCancelled = [bool]$ownerCancellation.IsCancellationRequested
$ownerCancellation.Dispose()
$cleanupResource = [IO.MemoryStream]::new()
$cleanupResource.Dispose()
$successCancellation = [Threading.CancellationTokenSource]::new()
$successCancellation.Cancel()
$successCancelled = [bool]$successCancellation.IsCancellationRequested
$successCancellation.Dispose()
$successReturned = $false
$successTimedOut = $false
try {
    $null = New-CvrRuntimeProbeHttpSuccess -Probe ([PSCustomObject]@{ protocol = 'http' }) -CoreProcessId 1 -BodySha256 ('0' * 64) -Deadline $TestDeadline
    $successReturned = $true
} catch {
    $successTimedOut = ([string]$_.Exception.GetBaseException().Message -ceq 'CVR_RUNTIME_PROBE:http-timeout')
}
return [PSCustomObject]@{
    TaskTimedOut = $taskTimedOut
    TaskReturned = $taskReturned
    OwnerTimedOut = $ownerTimedOut
    OwnerCancelled = $ownerCancelled
    SuccessTimedOut = $successTimedOut
    SuccessReturned = $successReturned
    SuccessCancelled = $successCancelled
    CleanupCompleted = $cleanupResource.CanRead -eq $false
}
'@
    $deadlineOperationBody = $deadlineOperationBody.Replace('__STOP_FUNCTION__',$deadlineFunctionTexts['Stop-CvrRuntimeProbe'])
    $deadlineOperationBody = $deadlineOperationBody.Replace('__ASSERT_FUNCTION__',$deadlineFunctionTexts['Assert-CvrRuntimeProbeDeadline'])
    $deadlineOperationBody = $deadlineOperationBody.Replace('__WAIT_FUNCTION__',$deadlineFunctionTexts['Wait-CvrRuntimeProbeTask'])
    $deadlineOperationBody = $deadlineOperationBody.Replace('__SUCCESS_FUNCTION__',$deadlineFunctionTexts['New-CvrRuntimeProbeHttpSuccess'])
    $deadlineOperationScript = [scriptblock]::Create($deadlineOperationBody)
    function Invoke-PreflightRuntimeBodyDeadlineCase([IO.Stream]$Stream,[DateTime]$Deadline) {
        $cancellation = [Threading.CancellationTokenSource]::new()
        try { return & $deadlineReaderScript $Stream $Deadline $cancellation }
        finally {
            $cancellation.Dispose()
            $Stream.Dispose()
        }
    }
    $deadlineStreamSource = @'
using System.IO;
using System.Threading;
using System.Threading.Tasks;
public sealed class CvrRuntimeProbeDeadlineTestStream : MemoryStream
{
    private readonly bool _returnDataOnCancellation;
    private readonly byte _lateByte;
    public int ReadCount { get; private set; }
    public CvrRuntimeProbeDeadlineTestStream(byte[] bytes, bool returnDataOnCancellation) : base(bytes)
    {
        _returnDataOnCancellation = returnDataOnCancellation;
        _lateByte = bytes.Length == 0 ? (byte)0 : bytes[0];
    }
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ReadCount++;
        if (ReadCount == 1)
        {
            var completion = new TaskCompletionSource<int>();
            cancellationToken.Register(() =>
            {
                if (_returnDataOnCancellation) buffer[offset] = _lateByte;
                completion.TrySetResult(_returnDataOnCancellation ? 1 : 0);
            });
            return completion.Task;
        }
        return base.ReadAsync(buffer, offset, count, cancellationToken);
    }
}
'@
    $null = Add-Type -TypeDefinition $deadlineStreamSource -ErrorAction Stop

    $expiredStream = [CvrRuntimeProbeDeadlineTestStream]::new([byte[]]@(65,66,67),$false)
    $expiredDeadline = Invoke-PreflightRuntimeBodyDeadlineCase -Stream $expiredStream -Deadline ([DateTime]::UtcNow.AddMilliseconds(-1))
    $expiredNoDigest = -not [bool]$expiredDeadline.Completed
    $expiredNoRead = ([int]$expiredDeadline.ReadCount -eq 0 -and [long]$expiredDeadline.Position -eq 0)
    $expiredPassed = ([bool]$expiredDeadline.TimedOut -and [bool]$expiredDeadline.CancellationRequested -and $expiredNoDigest -and $expiredNoRead)
    Write-Output ('STCVRC_CASE issue=102 case=expired-before-read result={0} timedOut={1} cancelled={2} noDigest={3} noRead={4}' -f $(if($expiredPassed){'PASS'}else{'FAIL'}),$expiredDeadline.TimedOut,$expiredDeadline.CancellationRequested,$expiredNoDigest,$expiredNoRead)

    $lateDataStream = [CvrRuntimeProbeDeadlineTestStream]::new([byte[]]@(65),$true)
    $lateDataDeadline = Invoke-PreflightRuntimeBodyDeadlineCase -Stream $lateDataStream -Deadline ([DateTime]::UtcNow.AddMilliseconds(1000))
    $lateDataNoDigest = -not [bool]$lateDataDeadline.Completed
    $lateDataSingleRead = ([int]$lateDataDeadline.ReadCount -eq 1)
    $lateDataPassed = ([bool]$lateDataDeadline.TimedOut -and [bool]$lateDataDeadline.CancellationRequested -and $lateDataNoDigest -and $lateDataSingleRead)
    Write-Output ('STCVRC_CASE issue=102 case=late-data result={0} timedOut={1} cancelled={2} noDigest={3} singleRead={4}' -f $(if($lateDataPassed){'PASS'}else{'FAIL'}),$lateDataDeadline.TimedOut,$lateDataDeadline.CancellationRequested,$lateDataNoDigest,$lateDataSingleRead)

    $lateEofStream = [CvrRuntimeProbeDeadlineTestStream]::new([byte[]]@(),$false)
    $lateEofDeadline = Invoke-PreflightRuntimeBodyDeadlineCase -Stream $lateEofStream -Deadline ([DateTime]::UtcNow.AddMilliseconds(1000))
    $lateEofNoDigest = -not [bool]$lateEofDeadline.Completed
    $lateEofSingleRead = ([int]$lateEofDeadline.ReadCount -eq 1)
    $lateEofPassed = ([bool]$lateEofDeadline.TimedOut -and [bool]$lateEofDeadline.CancellationRequested -and $lateEofNoDigest -and $lateEofSingleRead)
    Write-Output ('STCVRC_CASE issue=102 case=late-eof result={0} timedOut={1} cancelled={2} noDigest={3} singleRead={4}' -f $(if($lateEofPassed){'PASS'}else{'FAIL'}),$lateEofDeadline.TimedOut,$lateEofDeadline.CancellationRequested,$lateEofNoDigest,$lateEofSingleRead)
    if (-not ($expiredPassed -and $lateDataPassed -and $lateEofPassed)) {
        throw 'Runtime probe body reader accepted data or EOF outside its absolute deadline.'
    }
    $expiredSuccessDeadline = [DateTime]::UtcNow.AddMilliseconds(-1)
    $operationDeadlineResult = & $deadlineOperationScript $expiredSuccessDeadline
    $successGuardPassed = (
        [bool]$operationDeadlineResult.TaskTimedOut -and -not [bool]$operationDeadlineResult.TaskReturned -and
        [bool]$operationDeadlineResult.OwnerTimedOut -and [bool]$operationDeadlineResult.OwnerCancelled -and
        [bool]$operationDeadlineResult.SuccessTimedOut -and -not [bool]$operationDeadlineResult.SuccessReturned -and
        [bool]$operationDeadlineResult.SuccessCancelled -and [bool]$operationDeadlineResult.CleanupCompleted -and
        [bool]$successAfterCleanup
    )
    Write-Output ('STCVRC_CASE issue=102 case=cleanup-window-deadline result={0} taskTimedOut={1} taskReturned={2} ownerTimedOut={3} ownerCancelled={4} finalTimedOut={5} finalReturned={6} cancelled={7} cleanupCompleted={8} afterCleanup={9}' -f $(if($successGuardPassed){'PASS'}else{'FAIL'}),$operationDeadlineResult.TaskTimedOut,$operationDeadlineResult.TaskReturned,$operationDeadlineResult.OwnerTimedOut,$operationDeadlineResult.OwnerCancelled,$operationDeadlineResult.SuccessTimedOut,$operationDeadlineResult.SuccessReturned,$operationDeadlineResult.SuccessCancelled,$operationDeadlineResult.CleanupCompleted,$successAfterCleanup)
    if (-not $successGuardPassed) {
        throw 'Runtime probe accepted completed work after the overall deadline.'
    }

    $fullHttpDeadlineRequest = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $probeRequest -Depth 10 -Compress) -ErrorAction Stop
    $fullHttpDeadlineRequest.probes[1].url = $holdHeadersTarget
    $fullHttpTimeoutUnchanged = ([int]$fullHttpDeadlineRequest.probes[1].timeoutMs -eq [int]$probeRequest.probes[1].timeoutMs)
    $fullHttpDeadlineCountsBefore = Get-PreflightRuntimeProbeCounterSnapshot
    $fullHttpDeadline = Invoke-PreflightRuntimeProbeCase -Name 'full-http-deadline' -Request $fullHttpDeadlineRequest
    $clientClosedObservation = Wait-PreflightRuntimeProbeJson -Path $coreClientClosedPath -Primary $coreProcess -TimeoutSeconds 10
    $fullHttpDeadlineCountsAfter = Get-PreflightRuntimeProbeCounterSnapshot
    $fullHttpDeadlinePhase = Get-PreflightRuntimeProbeHttpPhase -StandardError ([string]$fullHttpDeadline.StdErr)
    $fullHttpNoDigest = (
        -not $fullHttpDeadline.Document.PSObject.Properties['probes'] -and
        -not $fullHttpDeadline.Document.PSObject.Properties['responseSha256']
    )
    $fullHttpDeadlinePassed = (
        $fullHttpDeadline.ExitCode -eq 1 -and
        [string]$fullHttpDeadline.Document.status -ceq 'FAIL' -and
        [string]$fullHttpDeadline.Document.reason -ceq 'http-timeout' -and
        [bool]$fullHttpDeadline.Document.timedOut -and
        $fullHttpDeadlinePhase -ceq 'send-wait' -and
        [bool]$clientClosedObservation.closed -and
        $fullHttpTimeoutUnchanged -and
        $fullHttpNoDigest -and
        (Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'coreDns') -eq 1 -and
        (Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'sentinelDns') -eq 0 -and
        (Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'coreHttp') -eq 1 -and
        (Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'sentinelHttp') -eq 0
    )
    Write-Output ('STCVRC_CASE issue=102 case=full-http-deadline result={0} timedOut={1} phase={2} clientClosed={3} timeoutUnchanged={4} noDigest={5} coreDns={6} coreHttp={7} sentinelDns={8} sentinelHttp={9}' -f $(if($fullHttpDeadlinePassed){'PASS'}else{'FAIL'}),$fullHttpDeadline.Document.timedOut,$fullHttpDeadlinePhase,$clientClosedObservation.closed,$fullHttpTimeoutUnchanged,$fullHttpNoDigest,(Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'coreDns'),(Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'coreHttp'),(Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'sentinelDns'),(Get-PreflightRuntimeProbeCounterDelta $fullHttpDeadlineCountsBefore $fullHttpDeadlineCountsAfter 'sentinelHttp'))
    if (-not $fullHttpDeadlinePassed) {
        throw 'Runtime probe exceeded its whole-operation HTTP deadline or did not cancel the owned proxy request.'
    }
    Stop-PreflightRuntimeProbeProcesses -Processes $runtimeProbeProcesses -StopPaths $runtimeProbeStopPaths
    $runtimeProbeStopPaths = @()
    Write-Output 'idle-preflight-fixture: core-owned-runtime-probes-passed'

    $pinnedFiles = [ordered]@{
        gui258 = $pinPaths.gui258
        serviceExe258 = $pinPaths.serviceExe258
        programFilesCore = $programFilesPath
        serviceCore = $serviceCorePath
        candidateCore = $pinPaths.candidateCore
        updateInstaller = $pinPaths.updateInstaller
        updateHelper = $pinPaths.updateHelper
        recoveryInstaller = $pinPaths.recoveryInstaller
        recoveryHelper = $pinPaths.recoveryHelper
    }
    $programFilesAcl = Get-Acl -LiteralPath $programFilesPath
    $serviceAcl = Get-Acl -LiteralPath $serviceCorePath
    $capture = [PSCustomObject]@{
        targetIdentity = $targetIdentity
        installDirectory = $programFilesDirectory
        guiSha256 = $expectedPins.gui258
        capturedAtUtc = [DateTime]::UtcNow
        coreShouldBeRunning = [bool]$false
        idleObservation = @{
            CoreShouldBeRunning = [bool]$false
            OwnedGuiProcessIds = [int[]]@()
            OwnedCoreProcessIds = [int[]]@()
            ControllerListening = [bool]$false
            OwnedListenerProcessIds = [int[]]@()
            ServiceStatus = 'Running'
            ExpectedProgramFilesCoreSha256 = $programFilesSha
            ObservedProgramFilesCoreSha256 = $programFilesSha
            ExpectedServiceCoreSha256 = $serviceSha
            ObservedServiceCoreSha256 = $serviceSha
        }
        pinnedFiles = $pinnedFiles
        corePair = @{
            programFiles = [PSCustomObject]@{
                path = $programFilesPath; pathPin = $programFilesPath
                backup = $programFilesBackup.backup; backupPathPin = $programFilesBackup.backupPathPin
                backupRoot = $programFilesBackup.backupRoot
                backupSddl = $programFilesBackup.backupSddl
                backupDirectorySddl = $programFilesBackup.backupDirectorySddl
                sha256 = $programFilesSha; sddl = $programFilesAcl.Sddl; acl = $programFilesAcl
            }
            service = [PSCustomObject]@{
                path = $serviceCorePath; pathPin = $serviceCorePath
                backup = $serviceBackup.backup; backupPathPin = $serviceBackup.backupPathPin
                backupRoot = $serviceBackup.backupRoot
                backupSddl = $serviceBackup.backupSddl
                backupDirectorySddl = $serviceBackup.backupDirectorySddl
                sha256 = $serviceSha; sddl = $serviceAcl.Sddl; acl = $serviceAcl
            }
        }
    }
    foreach ($role in @('programFiles', 'service')) {
        $entry = $capture.corePair[$role]
        $entry.acl = [ordered]@{ Sddl = [string]$entry.sddl }
    }
    $legacyForCapture = [ordered]@{
        files = @($legacyFixture.state.files | ForEach-Object {
            [ordered]@{ path=[string]$_.path; present=[bool]$_.present; bytes=$_.bytes; sddl=$_.sddl }
        })
        registry = @($legacyFixture.state.registry | ForEach-Object {
            [ordered]@{ hive=[string]$_.hive; name=[string]$_.name; present=[bool]$_.present; kind=$_.kind; data=$_.data }
        })
    }
    $capture | Add-Member -MemberType NoteProperty -Name 'rollbackState' -Value ([ordered]@{
        schemaVersion = 1
        installDirectory = $programFilesDirectory
        gui = Save-CvrIdleFilePreimageBackup -Root $localRoot -Role 'gui' -SourcePath $guiPath -ExpectedDirectory $programFilesDirectory -ExpectedSha256 $expectedPins.gui258
        serviceExe = Save-CvrIdleFilePreimageBackup -Root $localRoot -Role 'service-exe' -SourcePath $serviceExePath -ExpectedDirectory $serviceExeDirectory -ExpectedSha256 $expectedPins.serviceExe258
        legacyState = $legacyForCapture
        serviceIntent = (Assert-CvrIdleServiceDesiredState -ServiceDataRoot $script:issue136StateRoot -ExpectedOwnerSid $script:issue136OwnerSid)
        observer = [ordered]@{
            ownerSid = $script:issue136OwnerSid
            sessionId = [int][Diagnostics.Process]::GetCurrentProcess().SessionId
            serviceAccountSid = 'S-1-5-18'
            serviceProcessId = 8101
        }
    })
    $capture.capturedAtUtc = $capture.capturedAtUtc.ToString('o')
    $writerRequest = [ordered]@{
        Capture = $capture
        ExpectedTargetIdentity = $targetIdentity
        ExpectedPins = $expectedPins
        PackageRoot = $packageRoot
        ExpectedStageRoot = $stageRoot
        ExpectedPackageManifestSha256 = $manifestSha256
    }
    $writerPath = Join-Path $PSScriptRoot 'windows_idle_preflight_package_writer.ps1'
    $operatorPath = Join-Path $networkLabStageRoot 'windows_idle_capture_operator.ps1'
    $seedPath = Join-Path $localRoot 'capture-seed.json'
    $seedCapture = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $capture -Depth 20 -Compress) -ErrorAction Stop
    $null = $seedCapture.PSObject.Properties.Remove('capturedAtUtc')
    $null = $seedCapture.PSObject.Properties.Remove('idleObservation')
    $null = $seedCapture.PSObject.Properties.Remove('rollbackState')
    $seedRequest = [ordered]@{
        Capture = $seedCapture
        ExpectedTargetIdentity = $targetIdentity
        ExpectedPins = $expectedPins
        Observer = [ordered]@{
            ExpectedOwnerSid = $script:issue136OwnerSid
            ExpectedSessionId = [int][Diagnostics.Process]::GetCurrentProcess().SessionId
            ExpectedServiceAccountSid = 'S-1-5-18'
        }
    }
    $seedBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes(
        (ConvertTo-Json -InputObject $seedRequest -Depth 20 -Compress -ErrorAction Stop)
    )
    Write-PreflightTestFile -Path $seedPath -Bytes $seedBytes -Protected
    $operatorFixtureRoot = Join-Path $fixtureRoot 'operator-fixtures'
    New-PreflightTestDirectory $operatorFixtureRoot
    $bootstrapPath = Join-Path $operatorFixtureRoot 'operator-bootstrap.ps1'
    $bootstrapSource = @'
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OperatorPath,
    [Parameter(Mandatory = $true)][string]$StageRoot,
    [Parameter(Mandatory = $true)][string]$ExpectedPackageManifestSha256,
    [Parameter(Mandatory = $true)][string]$RequestPath,
    [Parameter(Mandatory = $true)][string]$ScenarioPath,
    [string]$ProgressPath,
    [ValidateRange(1, 300)][int]$TimeoutSeconds = 30
)
$ErrorActionPreference = 'Stop'
$global:scenario = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($ScenarioPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop

function global:Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName, [string]$Filter, [string[]]$Property)
    if ($ClassName -ceq 'Win32_Service') { return $global:scenario.Service }
    if ($ClassName -ceq 'Win32_Process') { return @($global:scenario.Processes) }
    throw 'synthetic observation unavailable'
}

function global:Invoke-CimMethod {
    [CmdletBinding()]
    param([object]$InputObject, [string]$MethodName)
    if ($MethodName -cne 'GetOwnerSid') { throw 'synthetic owner unavailable' }
    if (@($global:scenario.UnknownOwnerPids) -contains [int]$InputObject.ProcessId) {
        return [PSCustomObject]@{ ReturnValue = 2; Sid = $null }
    }
    return [PSCustomObject]@{ ReturnValue = 0; Sid = [string]$InputObject.OwnerSid }
}

function global:Get-Service {
    [CmdletBinding()]
    param([string]$Name)
    if ($Name -cne 'clash_verge_service') { throw 'synthetic service unavailable' }
    return [PSCustomObject]@{ Status = [string]$global:scenario.Service.State }
}

function global:Get-NetTCPConnection {
    [CmdletBinding()]
    param([string]$State)
    if ([bool]$global:scenario.FailTcp) { throw 'synthetic listener unavailable' }
    return @($global:scenario.TcpOwnerProcessIds | ForEach-Object {
        [PSCustomObject]@{ State = 'Listen'; OwningProcess = [int]$_ }
    })
}

function global:Get-NetUDPEndpoint {
    [CmdletBinding()]
    param()
    if ([bool]$global:scenario.FailUdp) { throw 'synthetic listener unavailable' }
    return @($global:scenario.UdpOwnerProcessIds | ForEach-Object {
        [PSCustomObject]@{ OwningProcess = [int]$_ }
    })
}

$previousPhasePath = $env:STCVRC_TEST_CAPTURE_PHASE_PATH
try {
    if ([string]::IsNullOrWhiteSpace($ProgressPath)) {
        Remove-Item Env:STCVRC_TEST_CAPTURE_PHASE_PATH -ErrorAction SilentlyContinue
    } else {
        $env:STCVRC_TEST_CAPTURE_PHASE_PATH = $ProgressPath
    }
    & $OperatorPath -StageRoot $StageRoot -ExpectedPackageManifestSha256 $ExpectedPackageManifestSha256 -RequestPath $RequestPath -TimeoutSeconds $TimeoutSeconds
    $operatorExitCode = $LASTEXITCODE
} finally {
    if ($null -eq $previousPhasePath) {
        Remove-Item Env:STCVRC_TEST_CAPTURE_PHASE_PATH -ErrorAction SilentlyContinue
    } else {
        $env:STCVRC_TEST_CAPTURE_PHASE_PATH = $previousPhasePath
    }
}
if ($null -eq $operatorExitCode) { throw 'Operator exit code was unavailable.' }
exit ([int]$operatorExitCode)
'@
    Write-PreflightTestFile -Path $bootstrapPath -Bytes ([Text.UTF8Encoding]::new($false, $true).GetBytes($bootstrapSource)) -Protected
    $operatorServiceExePath = [string]$pinPaths.serviceExe258
    if ($Issue135ApplyCheck) {
        $stageRoot = [IO.Path]::GetFullPath($Issue135VerifiedStageRoot)
        $manifestSha256 = $Issue135ExpectedPackageManifestSha256.ToLowerInvariant()
        $manifestPath = Join-Path $stageRoot 'source-manifest.json'
        if ((Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $manifestSha256) {
            throw 'Issue 135 verified stage manifest digest changed.'
        }
        $issue135StageBinding = Get-CvrIdlePackageStageBinding -StageRoot $stageRoot -ExpectedStageRoot $stageRoot -ExpectedPackageManifestSha256 $manifestSha256
        try {
            if ([string]$issue135StageBinding.SourceManifestSha256 -cne $manifestSha256) {
                throw 'Issue 135 verified stage binding changed.'
            }
            $issue135Manifest = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($manifestPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
            if ([int]$issue135Manifest.schemaVersion -ne 1) { throw 'Issue 135 verified stage schema changed.' }
        } finally {
            foreach ($handle in @($issue135StageBinding.OpenFiles)) { if ($handle) { $handle.Dispose() } }
        }

        $networkLabStageRoot = Join-Path $stageRoot 'tools\network-lab'
        $operatorPath = Join-Path $networkLabStageRoot 'windows_idle_capture_operator.ps1'
        $localRoot = Join-Path $stageRoot 'local'
        $localItem = Get-Item -LiteralPath $localRoot -Force -ErrorAction Stop
        if (-not $localItem.PSIsContainer -or
            (([int]$localItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'Issue 135 verified stage local root is invalid.'
        }
        $null = Assert-CvrIdleCaptureAcl -Path $localRoot -Directory
        if (@(Get-ChildItem -LiteralPath $localRoot -Force -ErrorAction Stop).Count -ne 0) {
            throw 'Issue 135 verified stage local root was not empty before the fixture.'
        }
        $programFilesBackup = Save-CvrCorePreimageBackup -Root $localRoot -Label 'program-files' -SourcePath $programFilesPath -ExpectedSha256 $programFilesSha
        $serviceBackup = Save-CvrCorePreimageBackup -Root $localRoot -Label 'service' -SourcePath $serviceCorePath -ExpectedSha256 $serviceSha
        $issue135LocalRoot = [IO.Path]::GetFullPath($localRoot)
        $programFilesBackupDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath([string]$programFilesBackup.backup))
        $serviceBackupDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath([string]$serviceBackup.backup))
        if ([IO.Path]::GetFullPath([string]$programFilesBackup.backupRoot) -ine $issue135LocalRoot -or
            [IO.Path]::GetFullPath([string]$serviceBackup.backupRoot) -ine $issue135LocalRoot -or
            [IO.Path]::GetDirectoryName($programFilesBackupDirectory) -ine $issue135LocalRoot -or
            [IO.Path]::GetDirectoryName($serviceBackupDirectory) -ine $issue135LocalRoot -or
            $programFilesBackupDirectory -ieq $serviceBackupDirectory) {
            throw 'Issue 135 split-core backups must use unique folders in the verified stage local root.'
        }

        $issue135PayloadPaths = [ordered]@{
            candidateCore = 'payload/verge-mihomo.exe'
            updateInstaller = 'payload/Clash.Verge_2.5.10_x64-setup.exe'
            updateHelper = 'payload/cvr-2.5.10/clash-verge-service-install.exe'
            recoveryInstaller = 'payload/Clash.Verge_2.5.8_x64-setup.exe'
            recoveryHelper = 'payload/cvr-2.5.8/clash-verge-service-install.exe'
        }
        $issue135StagePinPaths = [ordered]@{}
        $issue135ExpectedPins = [ordered]@{
            programFilesCore = $programFilesSha
            serviceCore = $serviceSha
        }
        foreach ($pinName in $issue135PayloadPaths.Keys) {
            $archivePath = [string]$issue135PayloadPaths[$pinName]
            $entries = @($issue135Manifest.files | Where-Object { [string]$_.path -ceq $archivePath })
            if ($entries.Count -ne 1 -or [string]$entries[0].sha256 -notmatch '^[0-9a-fA-F]{64}$') {
                throw 'Issue 135 verified stage payload pin is missing or ambiguous.'
            }
            $payloadPath = Join-Path $stageRoot ($archivePath.Replace('/', '\'))
            $payloadItem = Get-Item -LiteralPath $payloadPath -Force -ErrorAction Stop
            if ($payloadItem.PSIsContainer -or
                (([int]$payloadItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
                throw 'Issue 135 verified stage payload is not a regular file.'
            }
            $payloadSha256 = (Get-FileHash -LiteralPath $payloadPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            if ($payloadSha256 -cne ([string]$entries[0].sha256).ToLowerInvariant()) {
                throw 'Issue 135 verified stage payload bytes do not match their manifest pins.'
            }
            $issue135StagePinPaths[$pinName] = [IO.Path]::GetFullPath($payloadPath)
            $issue135ExpectedPins[$pinName] = $payloadSha256
        }
        if ([string]$issue135ExpectedPins.candidateCore -cne $issue135ServiceCoreSha256) {
            throw 'Issue 135 staged candidate core differs from the fresh source-built service preimage.'
        }

        $installer258 = [IO.Path]::GetFullPath([string]$env:CVR_258_INSTALLER)
        $installer2510 = [IO.Path]::GetFullPath([string]$env:CVR_2510_INSTALLER)
        $extract258 = Join-Path ([IO.Path]::GetDirectoryName($installer258)) 'extracted'
        $extract2510 = Join-Path ([IO.Path]::GetDirectoryName($installer2510)) 'extracted'
        $issue135ExtractedFiles258 = @(Get-ChildItem -LiteralPath $extract258 -File -Recurse -ErrorAction Stop)
        $issue135ExtractedFiles2510 = @(Get-ChildItem -LiteralPath $extract2510 -File -Recurse -ErrorAction Stop)
        $issue135GuiFiles258 = @($issue135ExtractedFiles258 | Where-Object { $_.Name -ieq 'clash-verge.exe' })
        $issue135ServiceExeFiles258 = @($issue135ExtractedFiles258 | Where-Object { $_.Name -ieq 'clash-verge-service.exe' })
        $issue135RecoveryCoreFiles258 = @($issue135ExtractedFiles258 | Where-Object { $_.Name -ieq 'verge-mihomo.exe' })
        $issue135CandidateGuiFiles = @($issue135ExtractedFiles2510 | Where-Object { $_.Name -ieq 'clash-verge.exe' })
        $issue135CandidateServiceExeFiles = @($issue135ExtractedFiles2510 | Where-Object { $_.Name -ieq 'clash-verge-service.exe' })
        if ($issue135GuiFiles258.Count -ne 1 -or $issue135ServiceExeFiles258.Count -ne 1 -or
            $issue135RecoveryCoreFiles258.Count -ne 1 -or
            [IO.Path]::GetFullPath([string]$issue135RecoveryCoreFiles258[0].FullName) -ine $issue135RecoveryCoreSourcePath258 -or
            $issue135CandidateGuiFiles.Count -ne 1 -or $issue135CandidateServiceExeFiles.Count -ne 1) {
            throw 'Issue 135 installer extraction paths are missing or ambiguous.'
        }
        $issue135GuiSourcePath258 = [IO.Path]::GetFullPath([string]$issue135GuiFiles258[0].FullName)
        $issue135ServiceExeSourcePath258 = [IO.Path]::GetFullPath([string]$issue135ServiceExeFiles258[0].FullName)
        $issue135GuiPath258 = [IO.Path]::GetFullPath($guiPath)
        $issue135ServiceExePath258 = [IO.Path]::GetFullPath($serviceExePath)
        $issue135CandidateGuiPath = [IO.Path]::GetFullPath([string]$issue135CandidateGuiFiles[0].FullName)
        $issue135CandidateServiceExePath = [IO.Path]::GetFullPath([string]$issue135CandidateServiceExeFiles[0].FullName)
        $issue135OldGuiSha256 = [string]$env:CVR_258_GUI_SHA256
        $issue135OldServiceExeSha256 = [string]$env:CVR_258_SERVICE_SHA256
        $issue135CandidateGuiSha256 = [string]$env:CVR_2510_GUI_SHA256
        $issue135CandidateServiceExeSha256 = [string]$env:CVR_2510_SERVICE_SHA256
        foreach ($digest in @($issue135OldGuiSha256, $issue135OldServiceExeSha256, $issue135CandidateGuiSha256, $issue135CandidateServiceExeSha256)) {
            if ($digest -notmatch '^[0-9a-fA-F]{64}$') { throw 'Issue 135 extracted installer digest is unavailable.' }
        }
        foreach ($entry in @(
            [PSCustomObject]@{ Path = $issue135GuiSourcePath258; Sha256 = $issue135OldGuiSha256 },
            [PSCustomObject]@{ Path = $issue135ServiceExeSourcePath258; Sha256 = $issue135OldServiceExeSha256 },
            [PSCustomObject]@{ Path = $issue135RecoveryCoreSourcePath258; Sha256 = $issue135RecoveryCoreSha256 },
            [PSCustomObject]@{ Path = $issue135CandidateGuiPath; Sha256 = $issue135CandidateGuiSha256 },
            [PSCustomObject]@{ Path = $issue135CandidateServiceExePath; Sha256 = $issue135CandidateServiceExeSha256 }
        )) {
            $item = Get-Item -LiteralPath $entry.Path -Force -ErrorAction Stop
            if ($item.PSIsContainer -or
                (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
                (Get-FileHash -LiteralPath $entry.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $entry.Sha256.ToLowerInvariant()) {
                throw 'Issue 135 extracted installer file did not match its prior pinned extraction.'
            }
        }
        if ([IO.Path]::GetFullPath($issue135GuiPath258) -ine [IO.Path]::GetFullPath($guiPath) -or
            [IO.Path]::GetFullPath($issue135ServiceExePath258) -ine [IO.Path]::GetFullPath((Join-Path $serviceExeDirectory 'clash-verge-service.exe'))) {
            throw 'Issue 135 synthetic installed GUI or service executable path is invalid.'
        }
        [IO.File]::WriteAllBytes($issue135GuiPath258, [IO.File]::ReadAllBytes($issue135GuiSourcePath258))
        $null = Assert-CvrIdleCaptureAcl -Path $issue135GuiPath258
        [IO.File]::WriteAllBytes($issue135ServiceExePath258, [IO.File]::ReadAllBytes($issue135ServiceExeSourcePath258))
        $null = Assert-CvrIdleCaptureAcl -Path $issue135ServiceExePath258
        if ((Get-FileHash -LiteralPath $issue135ServiceExePath258 -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $issue135OldServiceExeSha256.ToLowerInvariant()) { throw 'Issue 135 synthetic service executable does not match the pinned preimage.' }
        if ((Get-FileHash -LiteralPath $guiPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $issue135OldGuiSha256.ToLowerInvariant()) { throw 'Issue 135 synthetic installed GUI does not match the pinned preimage.' }

        $issue135ExpectedPins.gui258 = $issue135OldGuiSha256.ToLowerInvariant()
        $issue135ExpectedPins.serviceExe258 = $issue135OldServiceExeSha256.ToLowerInvariant()
        if ([IO.Path]::GetFullPath($programFilesPath) -ine [IO.Path]::GetFullPath([string]$seedRequest.Capture.corePair.programFiles.path) -or
            [IO.Path]::GetFullPath($serviceCorePath) -ine [IO.Path]::GetFullPath([string]$seedRequest.Capture.corePair.service.path)) {
            throw 'Issue 135 synthetic recovery core paths differ from the captured split-core preimages.'
        }
        foreach ($preimage in @(
            [PSCustomObject]@{ Path = $programFilesPath; Sha256 = $issue135RecoveryCoreSha256 },
            [PSCustomObject]@{ Path = $serviceCorePath; Sha256 = $issue135ServiceCoreSha256 }
        )) {
            $coreItem = Get-Item -LiteralPath $preimage.Path -Force -ErrorAction Stop
            if ($coreItem.PSIsContainer -or
                (([int]$coreItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
                (Get-FileHash -LiteralPath $preimage.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $preimage.Sha256) {
                throw 'Issue 135 synthetic split-core preimage does not match its pinned source.'
            }
            $null = Assert-CvrIdleCaptureAcl -Path $preimage.Path
        }
        $programFilesSha = (Get-FileHash -LiteralPath $programFilesPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $serviceSha = (Get-FileHash -LiteralPath $serviceCorePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $programFilesSddl = (Get-Acl -LiteralPath $programFilesPath -ErrorAction Stop).Sddl
        $serviceSddl = (Get-Acl -LiteralPath $serviceCorePath -ErrorAction Stop).Sddl
        if ($programFilesSha -cne $issue135RecoveryCoreSha256 -or
            $serviceSha -cne $issue135ServiceCoreSha256 -or $programFilesSha -ceq $serviceSha -or
            [string]$seedRequest.Capture.corePair.programFiles.sha256 -cne $programFilesSha -or
            [string]$seedRequest.Capture.corePair.service.sha256 -cne $serviceSha -or
            [string]$seedRequest.Capture.corePair.programFiles.sddl -cne $programFilesSddl -or
            [string]$seedRequest.Capture.corePair.service.sddl -cne $serviceSddl) {
            throw 'Issue 135 split-core preimage bytes or ACL changed before the Capture was bound.'
        }
        $issue135ExpectedPins.programFilesCore = $programFilesSha
        $issue135ExpectedPins.serviceCore = $serviceSha
        $issue135Capture = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $seedRequest.Capture -Depth 20 -Compress -ErrorAction Stop) -ErrorAction Stop
        $issue135Capture.guiSha256 = $issue135OldGuiSha256.ToLowerInvariant()
        $issue135Capture.pinnedFiles = [PSCustomObject][ordered]@{
            gui258 = $issue135GuiPath258
            serviceExe258 = $issue135ServiceExePath258
            programFilesCore = $programFilesPath
            serviceCore = $serviceCorePath
            candidateCore = $issue135StagePinPaths.candidateCore
            updateInstaller = $issue135StagePinPaths.updateInstaller
            updateHelper = $issue135StagePinPaths.updateHelper
            recoveryInstaller = $issue135StagePinPaths.recoveryInstaller
            recoveryHelper = $issue135StagePinPaths.recoveryHelper
        }
        foreach ($backupSpec in @(
            [PSCustomObject]@{ Entry = $issue135Capture.corePair.programFiles; Backup = $programFilesBackup; Sha256 = $programFilesSha },
            [PSCustomObject]@{ Entry = $issue135Capture.corePair.service; Backup = $serviceBackup; Sha256 = $serviceSha }
        )) {
            if ([string]$backupSpec.Entry.path -cne [string]$backupSpec.Entry.pathPin -or
                [string]$backupSpec.Entry.sha256 -cne [string]$backupSpec.Sha256 -or
                [string]$backupSpec.Entry.sddl -cne [string]$backupSpec.Entry.acl.Sddl -or
                [string]$backupSpec.Backup.sha256 -cne [string]$backupSpec.Sha256) {
                throw 'Issue 135 live core-pair identity changed before backup metadata binding.'
            }
            foreach ($name in @('backup','backupPathPin','backupRoot','backupSddl','backupDirectorySddl')) {
                $backupSpec.Entry | Add-Member -MemberType NoteProperty -Name $name -Value $backupSpec.Backup.$name -Force
            }
        }
        $issue135Request = [ordered]@{
            Capture = $issue135Capture
            ExpectedTargetIdentity = $targetIdentity
            ExpectedPins = [PSCustomObject]$issue135ExpectedPins
            Observer = $seedRequest.Observer
        }
        $seedRequest = $issue135Request
        $seedPath = Join-Path $localRoot 'capture-seed.json'
        $seedBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes(
            (ConvertTo-Json -InputObject $seedRequest -Depth 20 -Compress -ErrorAction Stop)
        )
        Write-PreflightTestFile -Path $seedPath -Bytes $seedBytes -Protected
        $expectedPins = $issue135ExpectedPins
        $operatorServiceExePath = $issue135ServiceExePath258
    }

    $operatorPackageInputPaths = if ($Issue135ApplyCheck) {
        @($issue135StagePinPaths.Values) + @($issue135GuiPath258, $issue135GuiSourcePath258, $issue135ServiceExePath258, $issue135ServiceExeSourcePath258, $issue135CandidateGuiPath, $issue135CandidateServiceExePath, $issue135RecoveryCoreSourcePath258, $issue135ServiceCoreSourcePath)
    } else {
        @($pinPaths.Values) + @($stagePinPaths.Values)
    }
    $operatorTrackedPaths = @(
        $manifestPath, $programFilesPath, $serviceCorePath,
        $programFilesBackup.backup, $serviceBackup.backup,
        $capture.rollbackState.gui.backup, $capture.rollbackState.serviceExe.backup, $seedPath,
        $issue136ActiveOwnerPath, $issue136DesiredStatePath
    ) + @($operatorPackageInputPaths) + @($operatorStageFiles | ForEach-Object { Join-Path $networkLabStageRoot $_ })
    $operatorInputSnapshot = Get-PreflightTestSnapshot -Paths $operatorTrackedPaths

    function New-CaptureOperatorScenario(
        [switch]$UnknownServiceOwner,
        [switch]$UnknownListener,
        [switch]$RunningCore,
        [switch]$RunningAlpha,
        [switch]$OrphanService,
        [switch]$DuplicateService,
        [string]$ServiceExePath
    ) {
        if ([string]::IsNullOrWhiteSpace($ServiceExePath)) { $ServiceExePath = [string]$pinPaths.serviceExe258 }
        $servicePid = 8101
        $service = [ordered]@{
            Name = 'clash_verge_service'
            State = 'Running'
            ProcessId = $servicePid
            PathName = '"' + $ServiceExePath + '"'
            StartName = 'LocalSystem'
        }
        $processes = [Collections.Generic.List[object]]::new()
        $processes.Add([PSCustomObject]@{
            Name = [IO.Path]::GetFileName($ServiceExePath)
            ExecutablePath = $ServiceExePath
            ProcessId = $servicePid
            ParentProcessId = 4
            SessionId = 0
            OwnerSid = 'S-1-5-18'
        })
        if ($OrphanService) { $processes.Clear() }
        if ($OrphanService -or $DuplicateService) {
            $serviceImagePid = if ($OrphanService) { 8111 } else { 8121 }
            $processes.Add([PSCustomObject]@{
                Name = [IO.Path]::GetFileName($ServiceExePath)
                ExecutablePath = $ServiceExePath
                ProcessId = $serviceImagePid
                ParentProcessId = 4
                SessionId = 0
                OwnerSid = 'S-1-5-18'
            })
        }
        $udpOwners = [int[]]@()
        if ($RunningCore) {
            $corePid = 8102
            $processes.Add([PSCustomObject]@{
                Name = 'verge-mihomo.exe'
                ExecutablePath = $serviceCorePath
                ProcessId = $corePid
                ParentProcessId = $servicePid
                SessionId = 0
                OwnerSid = 'S-1-5-18'
            })
            $udpOwners = [int[]]@($corePid)
        }
        if ($RunningAlpha) {
            $alphaPid = 8103
            $processes.Add([PSCustomObject]@{
                Name = 'verge-mihomo-alpha.exe'
                ExecutablePath = (Join-Path $programFilesDirectory 'verge-mihomo-alpha.exe')
                ProcessId = $alphaPid
                ParentProcessId = 8100
                SessionId = [int][Diagnostics.Process]::GetCurrentProcess().SessionId
                OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            })
            $udpOwners = [int[]]@($udpOwners + $alphaPid)
        }
        $unknownOwners = if ($UnknownServiceOwner) { [int[]]@($servicePid) } else { [int[]]@() }
        return [PSCustomObject]@{
            Service = [PSCustomObject]$service
            Processes = @($processes.ToArray())
            UnknownOwnerPids = $unknownOwners
            TcpOwnerProcessIds = [int[]]@()
            UdpOwnerProcessIds = $udpOwners
            FailTcp = $false
            FailUdp = [bool]$UnknownListener
        }
    }

    function Save-CaptureOperatorScenario([string]$Name, [object]$Scenario) {
        $path = Join-Path $operatorFixtureRoot ($Name + '.json')
        $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes(
            (ConvertTo-Json -InputObject $Scenario -Depth 5 -Compress -ErrorAction Stop)
        )
        Write-PreflightTestFile -Path $path -Bytes $bytes -Protected
        return $path
    }

    function Get-CaptureOperatorPhaseRecords([string]$Path) {
        $pattern = '^(?<phase>guard-(?:baseline|pin-(?:gui258|serviceExe258|programFilesCore|serviceCore|candidateCore|updateInstaller|updateHelper|recoveryInstaller|recoveryHelper)|core-(?:programFilesCore|serviceCore)-(?:backup|live|backup-(?:metadata|paths|directory-acl|file-acl|read|sha256)))-(?:start|complete)|worker-pending|(?:package-stage|plan|capture-receipt|normalize-capture|idle-baseline|synthetic-delay)-(?:start|complete)|operator-start|binding-start|binding-complete|observe-start|capture-guard|rollback-paths|rollback-legacy-state|rollback-gui-preimage|rollback-service-preimage|rollback-target-capture|rollback-state-validation|capture-start|plan-start|preflight-start|post-preflight-observation|complete|plan-writer-(?:capture-validation|rollback-validation|stage-binding|receipt-validation|plan-write)-(?:start|complete)|(?:capture|plan|preflight)-(?:request-serialize|process-start|stdin-write|stdin-closed|stdin-empty|child-wait|child-exited|output-drain|complete))\|(?<milliseconds>[0-9]{1,8})$'
        $records = [Collections.Generic.List[object]]::new()
        foreach ($line in [IO.File]::ReadAllLines($Path,[Text.Encoding]::ASCII)) {
            $match = [regex]::Match($line,$pattern)
            if (-not $match.Success) { continue }
            $milliseconds = [int]$match.Groups['milliseconds'].Value
            if ($milliseconds -gt 300000) { continue }
            $records.Add([PSCustomObject]@{
                Phase = [string]$match.Groups['phase'].Value
                Milliseconds = $milliseconds
            })
        }
        return $records.ToArray()
    }

    $shaVector = Get-CvrByteArraySha256 -Bytes ([byte[]]@(97,98,99))
    Assert-PreflightTest ($shaVector -ceq 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') 'SHA256 vector mismatch.'
    foreach ($invalidBytes in @([PSCustomObject]@{ value=$null },[PSCustomObject]@{ value=[byte[]]@() })) {
        $rejected = $false
        try { $null = Get-CvrByteArraySha256 -Bytes $invalidBytes.value } catch {
            $rejected = $_.Exception.GetBaseException().Message -ceq 'Byte array is required for SHA256.'
        }
        Assert-PreflightTest $rejected 'SHA256 invalid input was not rejected.'
    }

    $phaseParserProbePath = Join-Path $localRoot ('capture-phase-parser-' + [Guid]::NewGuid().ToString('N') + '.txt')
    $phaseParserProbeBytes = [Text.Encoding]::ASCII.GetBytes(
        'binding-start|17' + [Environment]::NewLine + 'plan-child-wait|45027' + [Environment]::NewLine +
        'guard-pin-updateInstaller-start|1234' + [Environment]::NewLine +
        'guard-core-serviceCore-backup-directory-acl-start|4321' + [Environment]::NewLine
    )
    Write-PreflightTestFile -Path $phaseParserProbePath -Bytes $phaseParserProbeBytes -Protected
    try {
        $phaseParserProbe = @(Get-CaptureOperatorPhaseRecords -Path $phaseParserProbePath)
        Assert-PreflightTest (
            $phaseParserProbe.Count -eq 4 -and
            [string]$phaseParserProbe[0].Phase -ceq 'binding-start' -and
            [int]$phaseParserProbe[0].Milliseconds -eq 17 -and
            [string]$phaseParserProbe[1].Phase -ceq 'plan-child-wait' -and
            [int]$phaseParserProbe[1].Milliseconds -eq 45027 -and
            [string]$phaseParserProbe[2].Phase -ceq 'guard-pin-updateInstaller-start' -and
            [int]$phaseParserProbe[2].Milliseconds -eq 1234 -and
            [string]$phaseParserProbe[3].Phase -ceq 'guard-core-serviceCore-backup-directory-acl-start' -and
            [int]$phaseParserProbe[3].Milliseconds -eq 4321
        ) 'Simple or nested Capture phase timing was parsed incorrectly.'
        Write-Host 'STCVRC_CASE issue=150 case=phase-parser-simple-nested result=PASS simple_ms=17 nested_ms=45027'
    } finally {
        Remove-Item -LiteralPath $phaseParserProbePath -Force -ErrorAction Stop
    }

    function Write-PreflightWorkerTrace([string[]]$PreviousDirectories) {
        if ($script:preflightChildTreeStopUnconfirmed) { return }
        $directories = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop |
            Where-Object { $_.FullName -notin $PreviousDirectories })
        if ($directories.Count -ne 1) { return }
        $directory = [IO.Path]::GetFullPath($directories[0].FullName)
        if ([IO.Path]::GetDirectoryName($directory) -ine [IO.Path]::GetFullPath($localRoot) -or
            [IO.Path]::GetFileName($directory) -cnotmatch '^preflight-idle-[0-9a-f]{32}$') { return }
        $trace = Join-Path $directory 'worker-phase.txt'
        if (-not (Test-Path -LiteralPath $trace -PathType Leaf)) { return }
        $null = Assert-CvrIdleCaptureAcl -Path $directory -Directory
        $null = Assert-CvrIdleCaptureAcl -Path $trace
        if ((Get-Item -LiteralPath $trace -Force -ErrorAction Stop).Length -gt 4096) { throw 'Preflight trace exceeded its limit.' }
        $records = @(Get-CaptureOperatorPhaseRecords -Path $trace | Where-Object {
            $_.Phase -cmatch '^(guard-(baseline|pin-(gui258|serviceExe258|programFilesCore|serviceCore|candidateCore|updateInstaller|updateHelper|recoveryInstaller|recoveryHelper)|core-(programFilesCore|serviceCore)-(?:backup|live|backup-(?:metadata|paths|directory-acl|file-acl|read|sha256)))-(start|complete)|worker-pending|(package-stage|plan|capture-receipt|normalize-capture|idle-baseline|synthetic-delay)-(start|complete))$'
        })
        if ($records.Count -eq 0) { return }
        $last = $records[$records.Count - 1]
        Write-Host ('STCVRC_PREFLIGHT_WORKER_PHASE phase={0} elapsed_ms={1}' -f $last.Phase,$last.Milliseconds)
        return $last
    }

    $reporterBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $reporterDirectory = Join-Path $localRoot ('preflight-idle-' + [Guid]::NewGuid().ToString('N'))
    try {
        New-PreflightTestDirectory $reporterDirectory
        $null = Set-CvrIdleCaptureAcl -Path $reporterDirectory -Directory
        Write-PreflightTestFile -Path (Join-Path $reporterDirectory 'worker-phase.txt') -Bytes ([Text.Encoding]::ASCII.GetBytes('guard-pin-updateInstaller-start|1234' + [Environment]::NewLine)) -Protected
        $reporterResult = Write-PreflightWorkerTrace -PreviousDirectories $reporterBefore
        Assert-PreflightTest ($reporterResult -and $reporterResult.Phase -ceq 'guard-pin-updateInstaller-start' -and $reporterResult.Milliseconds -eq 1234) 'Preflight worker reporter discarded a guard phase.'
    } finally {
        if (Test-Path -LiteralPath $reporterDirectory) { Remove-Item -LiteralPath $reporterDirectory -Recurse -Force -ErrorAction Stop }
    }

    function Invoke-CaptureOperatorScenario([string]$Name, [object]$Scenario) {
        $scenarioPath = Save-CaptureOperatorScenario -Name $Name -Scenario $Scenario
        $caseName = if ($Name -ceq 'valid') {
            if ($Issue135ApplyCheck) { 'capture-operator-valid-issue135' } else { 'capture-operator-valid' }
        } elseif ($Name -ceq 'positive-service-intent-no-core') {
            'capture-operator-issue136-positive'
        } else {
            'capture-operator-negative'
        }
        $phasePath = Join-Path $localRoot ('capture-phase-' + [Guid]::NewGuid().ToString('N') + '.txt')
        Write-PreflightTestFile -Path $phasePath -Bytes ([Text.Encoding]::ASCII.GetBytes(('operator-start|0' + [Environment]::NewLine))) -Protected
        $phaseWatch = [Diagnostics.Stopwatch]::StartNew()
        $preflightTraceDirectoriesBefore = @()
        if ($caseName -ceq 'capture-operator-valid-issue135') {
            $preflightTraceDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
        }
        try {
            $invocation = Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -RequestPath $seedPath -ScenarioPath $scenarioPath -CaseName $caseName -TimeoutSeconds 30 -ProgressPath $phasePath
            if ($caseName -ceq 'capture-operator-valid-issue135') { $null = Write-PreflightWorkerTrace -PreviousDirectories $preflightTraceDirectoriesBefore }
            $phaseRecords = @(Get-CaptureOperatorPhaseRecords -Path $phasePath)
            if ($Name -ceq 'valid') {
                $seenPhases = @{}
                foreach ($record in $phaseRecords) { $seenPhases[[string]$record.Phase] = $true }
                $simplePhases = @('binding-start','observe-start','capture-guard','plan-start','preflight-start','complete')
                $nestedPhases = @(
                    'capture-child-wait','plan-child-wait','preflight-child-wait',
                    'plan-writer-capture-validation-start','plan-writer-capture-validation-complete',
                    'plan-writer-rollback-validation-start','plan-writer-rollback-validation-complete',
                    'plan-writer-stage-binding-start','plan-writer-stage-binding-complete',
                    'plan-writer-receipt-validation-start','plan-writer-receipt-validation-complete',
                    'plan-writer-plan-write-start','plan-writer-plan-write-complete'
                )
                $simpleValid = $true
                foreach ($requiredPhase in $simplePhases) { if (-not $seenPhases.ContainsKey($requiredPhase)) { $simpleValid = $false } }
                $nestedValid = $true
                foreach ($requiredPhase in $nestedPhases) { if (-not $seenPhases.ContainsKey($requiredPhase)) { $nestedValid = $false } }
                Assert-PreflightTest ($phaseRecords.Count -gt 0 -and $simpleValid -and $nestedValid) 'Capture operator phase timing trace is incomplete.'
                Write-Host ('STCVRC_CAPTURE_OPERATOR_PHASE_TRACE case={0} simple={1} nested={2} records={3} result=PASS' -f
                    $caseName,$simpleValid,$nestedValid,$phaseRecords.Count)
            }
            return $invocation
        } catch {
            $phaseWatch.Stop()
            $phase = 'unknown'
            $phaseMilliseconds = 'unknown'
            if (-not $script:preflightChildTreeStopUnconfirmed) {
                try {
                    if ($caseName -ceq 'capture-operator-valid-issue135') { $null = Write-PreflightWorkerTrace -PreviousDirectories $preflightTraceDirectoriesBefore }
                    $phaseRecords = @(Get-CaptureOperatorPhaseRecords -Path $phasePath)
                    if ($phaseRecords.Count -gt 0) {
                        $lastPhase = $phaseRecords[$phaseRecords.Count - 1]
                        $phase = [string]$lastPhase.Phase
                        $phaseMilliseconds = [int]$lastPhase.Milliseconds
                    }
                } catch {}
            }
            $callMilliseconds = if ($phaseWatch.ElapsedMilliseconds -le 300000) { [string][int]$phaseWatch.ElapsedMilliseconds } else { 'unknown' }
            Write-Host ('STCVRC_CAPTURE_OPERATOR_PHASE case={0} phase={1} phase_ms={2} call_ms={3} tree_stop_unconfirmed={4} result=failed' -f
                $caseName,$phase,$phaseMilliseconds,$callMilliseconds,$script:preflightChildTreeStopUnconfirmed.ToString().ToLowerInvariant())
            throw
        } finally {
            if (-not $script:preflightChildTreeStopUnconfirmed -and (Test-Path -LiteralPath $phasePath -PathType Leaf)) {
                Remove-Item -LiteralPath $phasePath -Force -ErrorAction Stop
            }
        }
    }

    function Assert-CaptureOperatorNegative([string]$Name, [object]$Scenario, [string]$Status, [string]$Reason) {
        $before = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        $invocation = Invoke-CaptureOperatorScenario -Name $Name -Scenario $Scenario
        $after = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        Assert-CaptureOperatorNoOutput -Before $before -After $after -Reason $Reason
        Assert-CaptureOperatorResponse -Invocation $invocation -ExpectedStatus $Status -ExpectedReason $Reason -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $operatorServiceExePath -OwnerSid $seedRequest.Observer.ExpectedOwnerSid
    }

    $operatorOutputsBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $operatorCaptureDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $operatorPlanDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    function Invoke-PreflightFixtureCleanup {
        [CmdletBinding()]
        param(
            [Parameter(Mandatory = $true)]
            [ValidateSet('injected-stop-check','issue136-desired-state','alternate-pin','stale-seed','pin-drift')]
            [string]$Case,
            [Parameter(Mandatory = $true)][scriptblock]$CleanupScript
        )
        if ($script:preflightChildTreeStopUnconfirmed) {
            Write-Host ('STCVRC_PREFLIGHT_CHILD_CLEANUP case={0} mutation=skipped reason=tree-stop-unconfirmed' -f $Case)
            return $false
        }
        & $CleanupScript
        return $true
    }

    Assert-PreflightTest (-not $script:preflightChildTreeStopUnconfirmed) 'Stop-unconfirmed fixture guard was already set before its synthetic case.'
    $cleanupProbeRoot = Join-Path $localRoot ('unconfirmed-stop-' + [Guid]::NewGuid().ToString('N'))
    try {
        New-PreflightTestDirectory $cleanupProbeRoot
        $null = Set-CvrIdleCaptureAcl -Path $cleanupProbeRoot -Directory
        $cleanupProbeState = Join-Path $cleanupProbeRoot 'desired-state.json'
        $cleanupProbeSeed = Join-Path $cleanupProbeRoot 'seed.json'
        $cleanupProbeCore = Join-Path $cleanupProbeRoot 'core.exe'
        $cleanupProbeAlternate = Join-Path $cleanupProbeRoot 'alternate.exe'
        $cleanupProbeInitial = @(
            [byte[]]@(11,12,13),[byte[]]@(21,22,23),[byte[]]@(31,32,33),[byte[]]@(41,42,43)
        )
        $cleanupProbePaths = @($cleanupProbeState,$cleanupProbeSeed,$cleanupProbeCore,$cleanupProbeAlternate)
        for ($index = 0; $index -lt $cleanupProbePaths.Count; $index++) {
            Write-PreflightTestFile -Path $cleanupProbePaths[$index] -Bytes $cleanupProbeInitial[$index] -Protected
        }
        $cleanupProbeBefore = @{}
        for ($index = 0; $index -lt $cleanupProbePaths.Count; $index++) {
            $cleanupProbeBefore[$cleanupProbePaths[$index]] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($cleanupProbePaths[$index]))
        }
        $script:preflightChildTreeStopUnconfirmed = $true
        try {
            $cleanupProbeExecuted = Invoke-PreflightFixtureCleanup -Case 'injected-stop-check' -CleanupScript {
                [IO.File]::WriteAllBytes($cleanupProbeState,[byte[]]@(1,1))
                [IO.File]::WriteAllBytes($cleanupProbeSeed,[byte[]]@(2,2))
                [IO.File]::WriteAllBytes($cleanupProbeCore,[byte[]]@(3,3))
                Remove-Item -LiteralPath $cleanupProbeAlternate -Force -ErrorAction Stop
            }
        } finally {
            $script:preflightChildTreeStopUnconfirmed = $false
        }
        $cleanupProbePreserved = $true
        for ($index = 0; $index -lt $cleanupProbePaths.Count; $index++) {
            $path = $cleanupProbePaths[$index]
            if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -cne $cleanupProbeBefore[$path]) {
                $cleanupProbePreserved = $false
            }
        }
        Assert-PreflightTest (-not $cleanupProbeExecuted -and $cleanupProbePreserved) 'Unconfirmed child stop allowed fixture writes or deletion.'
        Write-Host 'STCVRC_CASE issue=150 case=unconfirmed-stop-fixture-preserved result=PASS writes=0 bytesPreserved=true deleteSkipped=true'
    } finally {
        $script:preflightChildTreeStopUnconfirmed = $false
        if (Test-Path -LiteralPath $cleanupProbeRoot -PathType Container) {
            Remove-Item -LiteralPath $cleanupProbeRoot -Recurse -Force -ErrorAction Stop
        }
    }

    $validOperator = Invoke-CaptureOperatorScenario -Name 'valid' -Scenario (New-CaptureOperatorScenario -ServiceExePath $operatorServiceExePath)
    $validOperatorResult = $validOperator.Document
    Assert-PreflightTest (
        $null -ne $validOperatorResult -and
        $validOperator.ExitCode -eq 0 -and
        [string]$validOperatorResult.status -ceq 'COMPLETE' -and
        [string]$validOperatorResult.reason -ceq 'preflight-complete' -and
        [string]$validOperatorResult.result -ceq 'PASS' -and
        [int]$validOperatorResult.exitCode -eq 0 -and
        $validOperatorResult.timedOut -is [bool] -and -not $validOperatorResult.timedOut -and
        $validOperatorResult.childStopped -is [bool] -and $validOperatorResult.childStopped -and
        [int]$validOperatorResult.childExitCode -eq 0 -and
        [string]$validOperatorResult.planSha256 -match '^[0-9a-f]{64}$' -and
        [string]$validOperatorResult.sourceManifestSha256 -ceq $manifestSha256 -and
        [string]$validOperatorResult.receiptId -match '^[0-9a-f]{32}$' -and
        [string]::IsNullOrEmpty($validOperator.StdErr)
    ) ('The public Capture operator did not complete Capture/Plan/Preflight with distinct PASS evidence. ' + (Get-CvrIdleOperatorFailureSummary -Child $validOperator))
    $validOperatorPrivacyAudit = Get-CaptureOperatorPublicAudit -StdOut $validOperator.StdOut -StdErr $validOperator.StdErr -ExpectedStatus 'COMPLETE' -ProtectedValues @($stageRoot,$seedPath,$targetIdentity,$operatorServiceExePath,$programFilesPath,[string]$seedRequest.Observer.ExpectedOwnerSid)
    Assert-PreflightTest (
        $validOperatorPrivacyAudit.singleJsonRecord -and $validOperatorPrivacyAudit.schemaMatch -and
        -not $validOperatorPrivacyAudit.protectedValueFound -and -not $validOperatorPrivacyAudit.pidFieldPresent
    ) ('The public Capture operator response audit failed. json=' + $validOperatorPrivacyAudit.singleJsonRecord +
        ' schema=' + $validOperatorPrivacyAudit.schemaMatch + ' protected=' + $validOperatorPrivacyAudit.protectedValueFound +
        ' pidField=' + $validOperatorPrivacyAudit.pidFieldPresent + '.')

    $operatorOutputsAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-PreflightTest (
        $operatorOutputsAfter.Capture -eq ($operatorOutputsBefore.Capture + 1) -and
        $operatorOutputsAfter.Plan -eq ($operatorOutputsBefore.Plan + 1) -and
        $operatorOutputsAfter.Preflight -eq ($operatorOutputsBefore.Preflight + 1)
    ) 'The public Capture operator did not create exactly one Capture, Plan, and Preflight record.'
    $operatorCaptureDirectories = @(
        Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop |
            Where-Object { $operatorCaptureDirectoriesBefore -notcontains $_.FullName }
    )
    $operatorPlanDirectories = @(
        Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop |
            Where-Object { $operatorPlanDirectoriesBefore -notcontains $_.FullName }
    )
    Assert-PreflightTest ($operatorCaptureDirectories.Count -eq 1 -and $operatorPlanDirectories.Count -eq 1) 'The operator created ambiguous Capture/Plan output.'
    $operatorCaptureDirectory = $operatorCaptureDirectories[0].FullName
    $operatorCaptureReceiptPath = Join-Path $operatorCaptureDirectory 'capture.json'
    $null = Assert-CvrIdleCaptureAcl -Path $operatorCaptureDirectory -Directory
    $null = Assert-CvrIdleCaptureAcl -Path $operatorCaptureReceiptPath
    $operatorCaptureReceipt = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($operatorCaptureReceiptPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    $issue136Failures = [Collections.Generic.List[string]]::new()
    $intentCaptureProperty136 = $operatorCaptureReceipt.rollbackState.PSObject.Properties['serviceIntent']
    $intentCaptureBound136 = $false
    if ($intentCaptureProperty136 -and $intentCaptureProperty136.Value -is [System.Management.Automation.PSCustomObject]) {
        $intentCapture136 = $intentCaptureProperty136.Value
        $intentCaptureBound136 = (
            [string]$intentCapture136.ownerSid -ceq $script:issue136OwnerSid -and
            $intentCapture136.activeOwnerPresent -is [bool] -and [bool]$intentCapture136.activeOwnerPresent -and
            $intentCapture136.desiredStatePresent -is [bool] -and [bool]$intentCapture136.desiredStatePresent -and
            $intentCapture136.coreShouldBeRunning -is [bool] -and -not [bool]$intentCapture136.coreShouldBeRunning -and
            [string]$intentCapture136.activeOwnerSha256 -cmatch '^[0-9a-f]{64}$' -and
            [string]$intentCapture136.activeOwnerSha256 -ceq [string]$script:issue136ActiveOwnerShaBaseline -and
            [string]$intentCapture136.desiredStateSha256 -cmatch '^[0-9a-f]{64}$' -and
            [string]$intentCapture136.desiredStateSha256 -ceq [string]$script:issue136DesiredStateShaBaseline -and
            -not $intentCapture136.PSObject.Properties['activeOwner'] -and
            -not $intentCapture136.PSObject.Properties['desiredState']
        )
    }
    Write-Host ('STCVRC_CASE issue=136 case=capture-owner-intent-binding result={0}' -f $(if ($intentCaptureBound136) { 'PASS' } else { 'FAIL' }))
    if (-not $intentCaptureBound136) { $issue136Failures.Add('capture-owner-intent-binding') }
    Assert-PreflightTest (
        [string]$operatorCaptureReceipt.packageStageBinding.sourceManifestSha256 -ceq $manifestSha256 -and
        [string]$operatorCaptureReceipt.idleObservation.ServiceStatus -ceq 'Running' -and
        $operatorCaptureReceipt.idleObservation.CoreShouldBeRunning -is [bool] -and -not $operatorCaptureReceipt.idleObservation.CoreShouldBeRunning -and
        $operatorCaptureReceipt.idleObservation.ControllerListening -is [bool] -and -not $operatorCaptureReceipt.idleObservation.ControllerListening -and
        @($operatorCaptureReceipt.idleObservation.OwnedGuiProcessIds).Count -eq 0 -and
        @($operatorCaptureReceipt.idleObservation.OwnedCoreProcessIds).Count -eq 0 -and
        @($operatorCaptureReceipt.idleObservation.OwnedListenerProcessIds).Count -eq 0
    ) 'The public Capture receipt did not preserve the fresh owner-scoped idle observation and stage pin.'
    if ($Issue135ApplyCheck) {
        $capturedPair = $operatorCaptureReceipt.corePair
        $programFilesBackupPath = [IO.Path]::GetFullPath([string]$capturedPair.programFiles.backup)
        $serviceBackupPath = [IO.Path]::GetFullPath([string]$capturedPair.service.backup)
        $programFilesBackupDirectory = [IO.Path]::GetDirectoryName($programFilesBackupPath)
        $serviceBackupDirectory = [IO.Path]::GetDirectoryName($serviceBackupPath)
        if ([string]$capturedPair.programFiles.sha256 -cne $issue135RecoveryCoreSha256 -or
            [string]$capturedPair.service.sha256 -cne $issue135ServiceCoreSha256 -or
            [string]$capturedPair.programFiles.sha256 -ceq [string]$capturedPair.service.sha256 -or
            [IO.Path]::GetFullPath([string]$capturedPair.programFiles.backupRoot) -ine $issue135LocalRoot -or
            [IO.Path]::GetFullPath([string]$capturedPair.service.backupRoot) -ine $issue135LocalRoot -or
            [IO.Path]::GetFullPath([string]$capturedPair.programFiles.backupPathPin) -ine $programFilesBackupPath -or
            [IO.Path]::GetFullPath([string]$capturedPair.service.backupPathPin) -ine $serviceBackupPath -or
            [IO.Path]::GetDirectoryName($programFilesBackupDirectory) -ine $issue135LocalRoot -or
            [IO.Path]::GetDirectoryName($serviceBackupDirectory) -ine $issue135LocalRoot -or
            $programFilesBackupDirectory -ieq $serviceBackupDirectory) {
            throw 'Issue 135 public Capture did not retain the split preimages and unique stage-local backups.'
        }
        $null = Get-CvrCorePreimageBackupBytes -Entry $capturedPair.programFiles -Role 'Program Files'
        $null = Get-CvrCorePreimageBackupBytes -Entry $capturedPair.service -Role 'service'
        Write-Host 'STCVRC_CASE issue=135 case=captured-split-core result=PASS programFiles=stock-installer service=source-built distinct=true stageBackups=unique'
    }
    $operatorPlanDirectory = $operatorPlanDirectories[0].FullName
    $operatorPlanPath = Join-Path $operatorPlanDirectory 'plan.json'
    $null = Assert-CvrIdleCaptureAcl -Path $operatorPlanDirectory -Directory
    $null = Assert-CvrIdleCaptureAcl -Path $operatorPlanPath
    $operatorPlanRecord = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($operatorPlanPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    Assert-PreflightTest (
        (Get-FileHash -LiteralPath $operatorPlanPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq [string]$validOperatorResult.planSha256 -and
        [string]$operatorPlanRecord.packageStageBinding.sourceManifestSha256 -ceq $manifestSha256
    ) 'The public Plan record did not match its reported digest and trusted stage pin.'
    $operatorPreflightInvocation = [PSCustomObject]@{
        ExitCode = [int]$validOperatorResult.exitCode
        StdOut = [string]$validOperator.StdOut
        StdErr = [string]$validOperator.StdErr
        Document = $validOperatorResult
    }
    Assert-PreflightReceipt -Invocation $operatorPreflightInvocation -ExpectedResult 'PASS' -ExpectedExitCode 0 -ExpectedChildExitCode 0 -ExpectedTimedOut $false -StageRoot $stageRoot

    if ($Issue135ApplyCheck) {
        $verifiedOperator = Get-Item -LiteralPath ([IO.Path]::GetFullPath($Issue135VerifiedTargetOperatorPath)) -Force -ErrorAction Stop
        if ($verifiedOperator.PSIsContainer -or
            (([int]$verifiedOperator.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
            $verifiedOperator.FullName -ine (Join-Path $networkLabStageRoot 'windows_idle_preflight_target_operator.ps1')) {
            throw 'Issue 135 staged operator identity is invalid.'
        }
        . $verifiedOperator.FullName
        $issue135RuntimePath = [IO.Path]::GetFullPath((Join-Path $networkLabStageRoot 'windows_idle_target_runtime.ps1'))
        $issue135HostExerciseCommands = @(Get-Command -Name 'Invoke-CvrIdleHostCoreExercise' -CommandType Function -All | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string]$_.ScriptBlock.File) -and
            [IO.Path]::GetFullPath([string]$_.ScriptBlock.File) -ieq $issue135RuntimePath
        })
        Assert-PreflightTest ($issue135HostExerciseCommands.Count -eq 1) 'Issue 135 could not select the single verified stage host-exercise function.'
        $issue135HostExerciseScript = $issue135HostExerciseCommands[0].ScriptBlock
        $global:issue135CallerShadowInvoked = $false
        function global:Invoke-CvrIdleHostCoreExercise {
            $global:issue135CallerShadowInvoked = $true
            throw 'Issue 135 caller shadow must not execute.'
        }

        $issue135PreflightReceiptPath = Join-Path (Join-Path $localRoot ('preflight-idle-' + [string]$validOperatorResult.receiptId)) 'result.json'
        $issue135TrackedPaths = @($operatorTrackedPaths) + @(
            $operatorCaptureReceiptPath, $operatorPlanPath, $issue135PreflightReceiptPath, $issue135CandidateGuiPath
        )
        $issue135Arguments = @{
            CaptureReceiptPath = $operatorCaptureReceiptPath
            PlanPath = $operatorPlanPath
            PreflightReceiptPath = $issue135PreflightReceiptPath
            ExpectedPlanSha256 = [string]$validOperatorResult.planSha256
            ExpectedStageRoot = $stageRoot
            ExpectedPackageManifestSha256 = $manifestSha256
            ExpectedTargetIdentity = $targetIdentity
            ExpectedPins = $expectedPins
            ExpectedCandidateGuiSha256 = $issue135CandidateGuiSha256.ToLowerInvariant()
            ExpectedCandidateServiceExeSha256 = $issue135CandidateServiceExeSha256.ToLowerInvariant()
        }

        $invalidPlanArguments = @{}
        foreach ($name in $issue135Arguments.Keys) { $invalidPlanArguments[$name] = $issue135Arguments[$name] }
        $invalidPlanArguments.ExpectedPlanSha256 = '0000000000000000000000000000000000000000000000000000000000000000'
        $invalidPlanOutputsBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        $invalidPlanSnapshotBefore = Get-PreflightTestSnapshot -Paths $issue135TrackedPaths
        $invalidPlanFailure = $null
        try { $null = Invoke-CvrIdlePreflightTargetAcceptance @invalidPlanArguments } catch { $invalidPlanFailure = $_ }
        Assert-PreflightTest (
            $invalidPlanFailure -and
            $invalidPlanFailure.Exception.GetBaseException() -is [System.Management.Automation.RuntimeException] -and
            [string]$invalidPlanFailure.Exception.GetBaseException().Message -ceq 'Idle handoff Plan or stage pin mismatch.'
        ) 'Verified staged Apply did not refuse an altered Plan digest at the authorization boundary.'
        $invalidPlanOutputsAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        Assert-CaptureOperatorNoOutput -Before $invalidPlanOutputsBefore -After $invalidPlanOutputsAfter -Reason 'issue-135-invalid-plan-pin'
        Assert-PreflightTestSnapshot -Before $invalidPlanSnapshotBefore -Paths $issue135TrackedPaths
        Write-Host 'STCVRC_CASE issue=135 case=invalid-plan-pin result=PASS action=not-reached outputs=unchanged'

        $issue135ApplyResult = Invoke-CvrIdlePreflightTargetAcceptance @issue135Arguments
        if ($global:issue135CallerShadowInvoked -isnot [bool] -or $global:issue135CallerShadowInvoked) {
            throw 'Issue 135 caller-defined host-exercise function was invoked.'
        }
        $candidateTraffic = $issue135ApplyResult.candidateTrafficVerification
        $recoveryTraffic = $issue135ApplyResult.recoveryTrafficVerification
        foreach ($entry in @(
            [PSCustomObject]@{ name='candidate'; summary=$candidateTraffic; expectedSha=[string]$expectedPins.candidateCore },
            [PSCustomObject]@{ name='recovery'; summary=$recoveryTraffic; expectedSha=[string]$expectedPins.serviceCore }
        )) {
            if ([string]$entry.summary.status -cne 'PASS' -or
                [string]$entry.summary.phase -cne [string]$entry.name -or
                [string]$entry.summary.challenge -notmatch '^[0-9a-f]{32}$' -or
                [string]$entry.summary.coreSha256 -cne [string]$entry.expectedSha -or
                ($entry.summary.coreProcessId -isnot [int] -and $entry.summary.coreProcessId -isnot [long]) -or
                [int]$entry.summary.coreProcessId -le 0 -or
                $entry.summary.coreStartTimeUtc -isnot [DateTime] -or
                @($entry.summary.protocols | Where-Object { $_ -cin @('dns','http') }).Count -ne 2 -or
                $entry.summary.tunEnabled -isnot [bool] -or $entry.summary.tunEnabled -or
                $entry.summary.cleanupConfirmed -isnot [bool] -or -not $entry.summary.cleanupConfirmed) {
                throw ('Issue 135 ' + [string]$entry.name + ' same-stage traffic receipt is invalid.')
            }
        }
        if ([string]$issue135ApplyResult.status -cne 'PASS' -or
            $null -ne $issue135ApplyResult.actionErrorType -or
            $null -ne $issue135ApplyResult.restoreErrorType) {
            throw 'Issue 135 staged Apply did not complete and restore the idle baseline.'
        }
        $null = Assert-CvrCorePairPreimage -Preimage $operatorCaptureReceipt.corePair -Phase 'issue 135 packaged Apply final state'
        $null = Assert-CvrLegacyState -Expected $operatorCaptureReceipt.rollbackState.legacyState -Phase 'issue 135 packaged Apply final state'
        $null = Assert-CvrIdleRollbackState -Capture $operatorCaptureReceipt -ExpectedPins $expectedPins -ExpectedLocalRoot $localRoot
        $issue135Fresh = Get-CvrIdleOperatorFreshObservation -Capture $operatorCaptureReceipt -ExpectedPins $expectedPins
        $null = Assert-CvrIdleFreshObservation -Capture $operatorCaptureReceipt -Fresh $issue135Fresh
        $restoredProgramFilesSha = (Get-FileHash -LiteralPath $programFilesPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $restoredServiceCoreSha = (Get-FileHash -LiteralPath $serviceCorePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $restoredProgramFilesSddl = (Get-Acl -LiteralPath $programFilesPath -ErrorAction Stop).Sddl
        $restoredServiceCoreSddl = (Get-Acl -LiteralPath $serviceCorePath -ErrorAction Stop).Sddl
        if ($restoredProgramFilesSha -cne [string]$operatorCaptureReceipt.corePair.programFiles.sha256 -or
            $restoredServiceCoreSha -cne [string]$operatorCaptureReceipt.corePair.service.sha256 -or
            $restoredProgramFilesSha -ceq $restoredServiceCoreSha -or
            $restoredProgramFilesSddl -cne [string]$operatorCaptureReceipt.corePair.programFiles.sddl -or
            $restoredServiceCoreSddl -cne [string]$operatorCaptureReceipt.corePair.service.sddl) {
            throw 'Issue 135 rollback did not restore the exact distinct core preimage bytes and ACLs.'
        }
        Write-Host 'STCVRC_CASE issue=135 case=restored-split-core result=PASS programFiles=stock-installer service=source-built distinct=true sddlRestored=true'

        $challengeExpected = [Guid]::NewGuid().ToString('N')
        $challengeTampered = if ($challengeExpected -ceq ('0' * 32)) { '1' * 32 } else { '0' * 32 }
        $challengeContext = [PSCustomObject]@{
            Capture = $operatorCaptureReceipt
            ExpectedPins = $expectedPins
            StageRoot = $stageRoot
            SourceManifestSha256 = $manifestSha256
        }
        $challengeSnapshotBefore = Get-PreflightTestSnapshot -Paths $issue135TrackedPaths
        $challengeOutputsBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        $challengeStart = [DateTime]::UtcNow
        $challengeControl = Invoke-CvrIdleHostCoreExercise -Context $challengeContext -Phase recovery -Challenge $challengeExpected
        $challengeEnd = [DateTime]::UtcNow
        $null = Assert-CvrIdleCoreExerciseReceipt -Verification $challengeControl -Context $challengeContext -Phase recovery -Challenge $challengeExpected -StartedUtc $challengeStart -CompletedUtc $challengeEnd
        $tamperedProperties = [ordered]@{}
        foreach ($property in $challengeControl.PSObject.Properties) { $tamperedProperties[$property.Name] = $property.Value }
        $tamperedProperties.challenge = $challengeTampered
        $tamperedChallengeVerification = [PSCustomObject]$tamperedProperties
        $challengeFailure = $null
        try {
            $null = Assert-CvrIdleCoreExerciseReceipt -Verification $tamperedChallengeVerification -Context $challengeContext -Phase recovery -Challenge $challengeExpected -StartedUtc $challengeStart -CompletedUtc $challengeEnd
        } catch { $challengeFailure = $_.Exception.GetBaseException() }
        Assert-PreflightTest (
            $challengeFailure -and
            [string]$challengeFailure.Message -ceq 'Host exercise receipt does not bind the expected owner, core, challenge, probes and cleanup.'
        ) 'Host exercise accepted a response challenge different from the caller-retained nonce.'
        Assert-CaptureOperatorNoOutput -Before $challengeOutputsBefore -After (Get-CaptureOperatorOutputCounts -LocalRoot $localRoot) -Reason 'issue-135-challenge-mismatch'
        Assert-PreflightTestSnapshot -Before $challengeSnapshotBefore -Paths $issue135TrackedPaths
        Write-Host 'STCVRC_CASE issue=135 case=tampered-challenge result=PASS action=not-run outputs=unchanged'

        $stopCoreDirectory = Join-Path $localRoot 'issue135-stop-core'
        $null = New-Item -ItemType Directory -Path $stopCoreDirectory -ErrorAction Stop
        $null = Set-CvrIdleCaptureAcl -Path $stopCoreDirectory -Directory
        $stopCorePath = Join-Path $stopCoreDirectory 'verge-mihomo.exe'
        New-CvrIdleHostProtectedFile -Path $stopCorePath -Bytes ([IO.File]::ReadAllBytes([string]$issue135StagePinPaths.candidateCore))
        $stopCapture = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $operatorCaptureReceipt -Depth 20 -Compress -ErrorAction Stop) -ErrorAction Stop
        $stopCapture.installDirectory = $stopCoreDirectory
        $stopContext = [PSCustomObject]@{
            Capture = $stopCapture
            ExpectedPins = $expectedPins
            StageRoot = $stageRoot
            SourceManifestSha256 = $manifestSha256
        }
        $stopFixtureState = [PSCustomObject]@{
            OriginalStop = (Get-Item -LiteralPath 'Function:\Stop-CvrNativeProcessTree' -ErrorAction Stop).ScriptBlock
            ActualStops = [Collections.Generic.List[object]]::new()
            Injected = [bool]$false
        }
        $stopWrapper = {
            [CmdletBinding()]
            param(
                [Parameter(Mandatory)][object]$NativeProcess,
                [ValidateRange(1,120000)][int]$GraceWaitMilliseconds = 1000
            )
            $rootProcessId = [int]$NativeProcess.Job.RootProcessId
            $actual = & $stopFixtureState.OriginalStop -NativeProcess $NativeProcess -GraceWaitMilliseconds $GraceWaitMilliseconds
            $stopFixtureState.ActualStops.Add([PSCustomObject]@{
                role = [string]$NativeProcess.Role
                rootProcessId = $rootProcessId
                confirmed = [bool]$actual.confirmed
            })
            if (-not $stopFixtureState.Injected -and [string]$NativeProcess.Role -ceq 'fixture-helper') {
                $stopFixtureState.Injected = $true
                $typed = New-CvrNativeProcessException -Role 'fixture-helper' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
                return [PSCustomObject]@{ confirmed = [bool]$false; result = $actual.result; exception = $typed }
            }
            return $actual
        }.GetNewClosure()
        $stopFunctionPath = 'Function:\Stop-CvrNativeProcessTree'
        $stopWorkDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'host-exercise-*' -ErrorAction Stop | ForEach-Object { [IO.Path]::GetFullPath($_.FullName) })
        $stopError = $null
        Set-Item -LiteralPath $stopFunctionPath -Value $stopWrapper -Force -ErrorAction Stop
        try {
            $stopIntervals = [Collections.Generic.List[object]]::new()
            $stopBoundaries = [Collections.Generic.List[object]]::new()
            $null = & $issue135HostExerciseScript -Context $stopContext -Phase candidate -Challenge ([Guid]::NewGuid().ToString('N')) -NativeIntervals $stopIntervals -PhaseBoundaries $stopBoundaries
        } catch { $stopError = $_.Exception.GetBaseException() } finally {
            Set-Item -LiteralPath $stopFunctionPath -Value $stopFixtureState.OriginalStop -Force -ErrorAction Stop
        }
        $actualTreesStopped = (
            $stopFixtureState.Injected -and
            $stopFixtureState.ActualStops.Count -eq 2 -and
            @($stopFixtureState.ActualStops | Where-Object { -not [bool]$_.confirmed }).Count -eq 0
        )
        $typedStopPropagated = (
            $stopError -is [Stcvrc.CvrNativeProcessException] -and
            [string]$stopError.Role -ceq 'fixture-helper' -and
            [string]$stopError.Reason -ceq 'tree-stop-unconfirmed' -and
            -not [bool]$stopError.TreeStopped -and
            (Test-CvrNativeJobStopUnconfirmed -ErrorValue $stopError)
        )
        $mutationBlocked = $false
        try { Assert-CvrRuntimeMutationAllowed } catch {
            $mutationBlocked = [string]$_.Exception.GetBaseException().Message -ceq 'CVR runtime mutation is blocked because process stop was not proven.'
        }
        $stopWorkDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'host-exercise-*' -ErrorAction Stop | ForEach-Object { [IO.Path]::GetFullPath($_.FullName) })
        $newStopWorkDirectories = @($stopWorkDirectoriesAfter | Where-Object { $_ -notin $stopWorkDirectoriesBefore })
        $stopWorkRetained = $newStopWorkDirectories.Count -eq 1
        if ($stopWorkRetained) {
            $stopWorkItem = Get-Item -LiteralPath $newStopWorkDirectories[0] -Force -ErrorAction Stop
            $stopWorkRetained = $stopWorkItem.PSIsContainer -and
                (([int]$stopWorkItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -eq 0) -and
                [IO.Path]::GetDirectoryName($newStopWorkDirectories[0]) -ieq [IO.Path]::GetFullPath($localRoot)
        }
        Assert-PreflightTest (
            $actualTreesStopped -and $typedStopPropagated -and $mutationBlocked -and $stopWorkRetained
        ) 'Host exercise did not preserve typed stop-unconfirmed failure and block later runtime mutation.'
        try {
            Remove-Item -LiteralPath $newStopWorkDirectories[0] -Recurse -Force -ErrorAction Stop
            $null = Assert-CvrIdleCaptureAcl -Path $stopCoreDirectory -Directory
            Remove-Item -LiteralPath $stopCoreDirectory -Recurse -Force -ErrorAction Stop
            $script:cvrRuntimeMutationBlocked = $false
        } catch {
            throw 'Issue 135 synthetic stop-failure fixture cleanup was not safe.'
        }
        Write-Host 'STCVRC_CASE issue=135 case=typed-host-stop-failure result=PASS typedRefusal=true mutationBlocked=true actualTreesStopped=true retainedWorkCleaned=true'
        Assert-CaptureOperatorNoOutput -Before $challengeOutputsBefore -After (Get-CaptureOperatorOutputCounts -LocalRoot $localRoot) -Reason 'issue-135-runtime-fixtures'
        Write-Host 'STCVRC_CASE issue=135 case=verified-stage-apply result=PASS sameStage=true candidate=dns,http recovery=dns,http tun=false idleRestored=true'
    }
    # Issue 136: a persisted positive core intent refuses public Capture before creating handoff output.
    $issue136PositiveBaseline = [byte[]]$script:issue136DesiredStateBaseline
    try {
        Write-CvrIdleServiceIntentFixture -CoreShouldBeRunning $true -DesiredGeneration 2
        $issue136PositiveScenario = New-CaptureOperatorScenario
        $issue136CoreProcessCount = @($issue136PositiveScenario.Processes | Where-Object { [string]$_.Name -match 'verge-mihomo' }).Count
        $issue136PositiveStateBefore = Get-PreflightTestSnapshot -Paths @($issue136ActiveOwnerPath,$issue136DesiredStatePath)
        $issue136PositiveOutputsBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        $issue136PositiveInvocation = Invoke-CaptureOperatorScenario -Name 'positive-service-intent-no-core' -Scenario $issue136PositiveScenario
        $issue136PositiveOutputsAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        $issue136PositiveStateAfter = Get-PreflightTestSnapshot -Paths @($issue136ActiveOwnerPath,$issue136DesiredStatePath)
        $issue136PositiveDocument = $issue136PositiveInvocation.Document
        $issue136PositiveStatus = if ($issue136PositiveDocument -and [string]$issue136PositiveDocument.status -match '^(COMPLETE|REFUSED|INCOMPLETE)$') { [string]$issue136PositiveDocument.status } else { 'missing' }
        $issue136PositiveReason = if ($issue136PositiveDocument -and [string]$issue136PositiveDocument.reason -match '^[a-z][a-z0-9-]{0,63}$') { [string]$issue136PositiveDocument.reason } else { 'unknown' }
        $issue136PositiveStatePreserved = (
            $issue136PositiveStateBefore[$issue136ActiveOwnerPath].Sha256 -ceq $issue136PositiveStateAfter[$issue136ActiveOwnerPath].Sha256 -and
            $issue136PositiveStateBefore[$issue136ActiveOwnerPath].Sddl -ceq $issue136PositiveStateAfter[$issue136ActiveOwnerPath].Sddl -and
            $issue136PositiveStateBefore[$issue136DesiredStatePath].Sha256 -ceq $issue136PositiveStateAfter[$issue136DesiredStatePath].Sha256 -and
            $issue136PositiveStateBefore[$issue136DesiredStatePath].Sddl -ceq $issue136PositiveStateAfter[$issue136DesiredStatePath].Sddl
        )
        $issue136PositiveNoOutput = (
            $issue136PositiveOutputsBefore.Capture -eq $issue136PositiveOutputsAfter.Capture -and
            $issue136PositiveOutputsBefore.Plan -eq $issue136PositiveOutputsAfter.Plan -and
            $issue136PositiveOutputsBefore.Preflight -eq $issue136PositiveOutputsAfter.Preflight
        )
        $issue136PositiveAudit = Get-CaptureOperatorPublicAudit -StdOut $issue136PositiveInvocation.StdOut -StdErr $issue136PositiveInvocation.StdErr -ExpectedStatus 'REFUSED' -ProtectedValues @(
            $stageRoot,$seedPath,$targetIdentity,$script:issue136OwnerSid,$script:issue136OwnerKey,
            $script:issue136StateRoot,$script:issue136ActiveOwnerPath,$script:issue136DesiredStatePath
        )
        $issue136PositiveBlocked = (
            $issue136CoreProcessCount -eq 0 -and
            $issue136PositiveInvocation.ExitCode -eq 2 -and
            $issue136PositiveStatus -ceq 'REFUSED' -and
            $issue136PositiveReason -ceq 'not-idle' -and
            $issue136PositiveNoOutput -and $issue136PositiveStatePreserved -and
            $issue136PositiveAudit.singleJsonRecord -and
            -not $issue136PositiveAudit.protectedValueFound -and
            -not $issue136PositiveAudit.pidFieldPresent
        )
        Write-Host ('STCVRC_CASE issue=136 case=no-core-positive-intent result={0} processExit={1} coreProcesses={2} status={3} reason={4} noOutput={5} statePreserved={6} redacted={7}' -f
            $(if ($issue136PositiveBlocked) { 'PASS' } else { 'FAIL' }),
            $issue136PositiveInvocation.ExitCode,$issue136CoreProcessCount,$issue136PositiveStatus,$issue136PositiveReason,
            $issue136PositiveNoOutput,$issue136PositiveStatePreserved,
            (-not $issue136PositiveAudit.protectedValueFound -and -not $issue136PositiveAudit.pidFieldPresent)
        )
        if (-not $issue136PositiveBlocked) { $issue136Failures.Add('no-core-positive-intent') }
    } finally {
        $null = Invoke-PreflightFixtureCleanup -Case 'issue136-desired-state' -CleanupScript {
            [IO.File]::WriteAllBytes($script:issue136DesiredStatePath,$issue136PositiveBaseline)
        }
    }

    $wrongRootBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $wrongRoot = Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $fixtureRoot -ManifestSha256 $manifestSha256 -RequestPath $seedPath -ScenarioPath (Save-CaptureOperatorScenario -Name 'wrong-stage-root' -Scenario (New-CaptureOperatorScenario)) -CaseName 'capture-operator-stage-negative' -TimeoutSeconds 30
    $wrongRootAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-CaptureOperatorNoOutput -Before $wrongRootBefore -After $wrongRootAfter -Reason 'wrong-stage-root'
    Assert-CaptureOperatorResponse -Invocation $wrongRoot -ExpectedStatus 'INCOMPLETE' -ExpectedReason 'stage-path' -StageRoot $fixtureRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $operatorServiceExePath -OwnerSid $seedRequest.Observer.ExpectedOwnerSid

    $wrongDigestBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $wrongDigest = Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $stageRoot -ManifestSha256 '0000000000000000000000000000000000000000000000000000000000000000' -RequestPath $seedPath -ScenarioPath (Save-CaptureOperatorScenario -Name 'wrong-stage-digest' -Scenario (New-CaptureOperatorScenario)) -CaseName 'capture-operator-stage-negative' -TimeoutSeconds 30
    $wrongDigestAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-CaptureOperatorNoOutput -Before $wrongDigestBefore -After $wrongDigestAfter -Reason 'wrong-stage-digest'
    Assert-CaptureOperatorResponse -Invocation $wrongDigest -ExpectedStatus 'INCOMPLETE' -ExpectedReason 'stage-pin' -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $operatorServiceExePath -OwnerSid $seedRequest.Observer.ExpectedOwnerSid

    Assert-CaptureOperatorNegative -Name 'unknown-owner' -Scenario (New-CaptureOperatorScenario -UnknownServiceOwner) -Status 'INCOMPLETE' -Reason 'unknown-ownership'
    Assert-CaptureOperatorNegative -Name 'unknown-listener' -Scenario (New-CaptureOperatorScenario -UnknownListener) -Status 'INCOMPLETE' -Reason 'unknown-unavailable'
    Assert-CaptureOperatorNegative -Name 'running-core' -Scenario (New-CaptureOperatorScenario -RunningCore) -Status 'REFUSED' -Reason 'not-idle'
    Assert-CaptureOperatorNegative -Name 'running-alpha-core' -Scenario (New-CaptureOperatorScenario -RunningAlpha) -Status 'REFUSED' -Reason 'not-idle'
    Assert-CaptureOperatorNegative -Name 'orphan-service-process' -Scenario (New-CaptureOperatorScenario -OrphanService) -Status 'INCOMPLETE' -Reason 'unknown-service-pid'
    Assert-CaptureOperatorNegative -Name 'duplicate-service-process' -Scenario (New-CaptureOperatorScenario -DuplicateService) -Status 'INCOMPLETE' -Reason 'unknown-service-pid'

    foreach ($pinName in @('candidateCore','updateInstaller','recoveryInstaller')) {
        $alternatePath = Join-Path $localRoot ($pinName + '-alternate.exe')
        $alternateBytes = [byte[]]@(99, 88, 77)
        Write-PreflightTestFile -Path $alternatePath -Bytes $alternateBytes -Protected
        $alternateSeed = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($seedBytes)) -ErrorAction Stop
        $alternateSha = (Get-FileHash -LiteralPath $alternatePath -Algorithm SHA256).Hash.ToLowerInvariant()
        $alternateSeed.Capture.pinnedFiles.$pinName = $alternatePath
        $alternateSeed.ExpectedPins.$pinName = $alternateSha
        [IO.File]::WriteAllBytes($seedPath, [Text.UTF8Encoding]::new($false, $true).GetBytes((ConvertTo-Json -InputObject $alternateSeed -Depth 20 -Compress -ErrorAction Stop)))
        try {
            $alternateBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
            $alternate = Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -RequestPath $seedPath -ScenarioPath (Save-CaptureOperatorScenario -Name ($pinName + '-alternate-pin') -Scenario (New-CaptureOperatorScenario)) -CaseName 'capture-operator-alternate-pin' -TimeoutSeconds 30
            $alternateAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
            Assert-CaptureOperatorNoOutput -Before $alternateBefore -After $alternateAfter -Reason 'alternate-stage-pin'
            Assert-CaptureOperatorResponse -Invocation $alternate -ExpectedStatus 'INCOMPLETE' -ExpectedReason 'stage-pin' -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $operatorServiceExePath -OwnerSid $seedRequest.Observer.ExpectedOwnerSid
            Assert-PreflightTest (-not $alternate.StdOut.Contains($alternatePath) -and -not $alternate.StdErr.Contains($alternatePath)) 'Capture operator disclosed an alternate seed path.'
        } finally {
            $null = Invoke-PreflightFixtureCleanup -Case 'alternate-pin' -CleanupScript {
                [IO.File]::WriteAllBytes($seedPath, $seedBytes)
                if (Test-Path -LiteralPath $alternatePath -PathType Leaf) { Remove-Item -LiteralPath $alternatePath -Force -ErrorAction Stop }
            }
        }
        if (-not $script:preflightChildTreeStopUnconfirmed) {
            Assert-PreflightTest (-not (Test-Path -LiteralPath $alternatePath)) 'Alternate seed fixture cleanup failed.'
        }
    }

    $staleSeed = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($seedBytes)) -ErrorAction Stop
    $staleSeed.Capture | Add-Member -MemberType NoteProperty -Name capturedAtUtc -Value ([DateTime]::UtcNow.AddMinutes(-6).ToString('o'))
    [IO.File]::WriteAllBytes($seedPath, [Text.UTF8Encoding]::new($false, $true).GetBytes((ConvertTo-Json -InputObject $staleSeed -Depth 20 -Compress -ErrorAction Stop)))
    try {
        Assert-CaptureOperatorNegative -Name 'stale-seed' -Scenario (New-CaptureOperatorScenario) -Status 'INCOMPLETE' -Reason 'stale-seed'
    } finally {
        $null = Invoke-PreflightFixtureCleanup -Case 'stale-seed' -CleanupScript {
            [IO.File]::WriteAllBytes($seedPath, $seedBytes)
        }
    }

    $programFilesOriginalBytes = [IO.File]::ReadAllBytes($programFilesPath)
    try {
        [IO.File]::WriteAllBytes($programFilesPath, [byte[]]@(9, 9, 9, 9))
        Assert-CaptureOperatorNegative -Name 'pin-drift' -Scenario (New-CaptureOperatorScenario) -Status 'INCOMPLETE' -Reason 'unknown-pin-drift'
    } finally {
        $null = Invoke-PreflightFixtureCleanup -Case 'pin-drift' -CleanupScript {
            [IO.File]::WriteAllBytes($programFilesPath, $programFilesOriginalBytes)
        }
    }
    if (-not $script:preflightChildTreeStopUnconfirmed) {
        Assert-PreflightTestSnapshot $operatorInputSnapshot $operatorTrackedPaths
    }

    $wrongWriterManifest = ('0' * 64)
    if ($manifestSha256 -ceq $wrongWriterManifest) { $wrongWriterManifest = ('f' * 64) }
    $badCaptureRequest = [ordered]@{}
    foreach ($name in $writerRequest.Keys) { $badCaptureRequest[$name] = $writerRequest[$name] }
    $badCaptureRequest.ExpectedPackageManifestSha256 = $wrongWriterManifest
    $captureDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $badCapture = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Capture -Request $badCaptureRequest -TimeoutSeconds 30 -CaseName 'writer-capture-invalid-stage'
    $captureDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    Assert-PreflightTest (
        $badCapture.ExitCode -ne 0 -and $null -eq $badCapture.Document -and
        [string]::IsNullOrEmpty($badCapture.StdOut) -and
        -not [string]::IsNullOrEmpty($badCapture.StdErr) -and
        $captureDirectoriesAfter.Count -eq $captureDirectoriesBefore.Count
    ) 'Invalid Capture stage pin was not rejected before output.'

    $captureInvocation = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Capture -Request $writerRequest -TimeoutSeconds 30 -CaseName 'writer-capture-valid'
    Assert-PreflightTest ($captureInvocation.ExitCode -eq 0 -and $null -ne $captureInvocation.Document -and [string]::IsNullOrEmpty($captureInvocation.StdErr)) 'The actual PS5.1 Capture CLI did not return a clean result.'
    $captureResult = $captureInvocation.Document
    Assert-PreflightTest (
        (Test-Path -LiteralPath $captureResult.ReceiptPath -PathType Leaf) -and
        (Test-Path -LiteralPath $captureResult.CaptureDirectory -PathType Container) -and
        [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($captureResult.CaptureDirectory)) -ieq [IO.Path]::GetFullPath($localRoot) -and
        [IO.Path]::GetFileName($captureResult.CaptureDirectory) -match '^capture-idle-[0-9a-f]{32}$'
    ) 'The actual Capture CLI did not write its protected receipt under the staged local root.'
    $null = Assert-CvrIdleCaptureAcl -Path $captureResult.CaptureDirectory -Directory
    $null = Assert-CvrIdleCaptureAcl -Path $captureResult.ReceiptPath
    $captureReceipt = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($captureResult.ReceiptPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    Assert-PreflightTest (
        [IO.Path]::GetFullPath([string]$captureReceipt.packageStageBinding.stageRoot) -ceq $stageRoot -and
        [string]$captureReceipt.packageStageBinding.sourceManifestSha256 -ceq $manifestSha256
    ) 'The actual Capture CLI receipt did not bind the synthetic stage.'

    $planRequest = [ordered]@{}
    foreach ($name in $writerRequest.Keys) { $planRequest[$name] = $writerRequest[$name] }
    $planRequest.CaptureDirectory = [string]$captureResult.CaptureDirectory
    $planRequest.ReceiptPath = [string]$captureResult.ReceiptPath
    $planRequest.ExpectedPackageManifestSha256 = $wrongWriterManifest
    $planDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $badPlan = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Plan -Request $planRequest -TimeoutSeconds 30 -CaseName 'writer-plan-invalid-stage'
    $planDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    Assert-PreflightTest (
        $badPlan.ExitCode -ne 0 -and $null -eq $badPlan.Document -and
        [string]::IsNullOrEmpty($badPlan.StdOut) -and
        -not [string]::IsNullOrEmpty($badPlan.StdErr) -and
        $planDirectoriesAfter.Count -eq $planDirectoriesBefore.Count
    ) 'Invalid Plan stage pin was not rejected before output.'

    $planRequest.ExpectedPackageManifestSha256 = $manifestSha256
    $planInvocation = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Plan -Request $planRequest -TimeoutSeconds 30 -CaseName 'writer-plan-valid'
    Assert-PreflightTest ($planInvocation.ExitCode -eq 0 -and $null -ne $planInvocation.Document -and [string]::IsNullOrEmpty($planInvocation.StdErr)) 'The actual PS5.1 Plan CLI did not return a clean result.'
    $plan = $planInvocation.Document
    Assert-PreflightTest (
        (Test-Path -LiteralPath $plan.PlanPath -PathType Leaf) -and
        [IO.Path]::GetFileName($plan.PlanPath) -ceq 'plan.json' -and
        [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($plan.PlanPath)) -match '^prepared-idle-[0-9a-f]{32}$'
    ) 'The actual Plan CLI did not write the protected plan.'
    $null = Assert-CvrIdleCaptureAcl -Path ([IO.Path]::GetDirectoryName($plan.PlanPath)) -Directory
    $null = Assert-CvrIdleCaptureAcl -Path $plan.PlanPath
    $planRecord = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($plan.PlanPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    $planSha256 = (Get-FileHash -LiteralPath $plan.PlanPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    Assert-PreflightTest (
        [IO.Path]::GetFullPath([string]$planRecord.packageStageBinding.stageRoot) -ceq $stageRoot -and
        [string]$planRecord.packageStageBinding.sourceManifestSha256 -ceq $manifestSha256 -and
        [string]$plan.PlanSha256 -ceq $planSha256
    ) 'The actual Plan CLI did not produce the pinned stage-bound plan.'

    $scriptPath = Join-Path $PSScriptRoot 'windows_idle_preflight.ps1'
    $trackedPaths = @(
        $manifestPath, $programFilesPath, $serviceCorePath,
        $programFilesBackup.backup, $serviceBackup.backup,
        $capture.rollbackState.gui.backup, $capture.rollbackState.serviceExe.backup
    ) + @($pinPaths.Values) + @($stagePinPaths.Values) + @($captureResult.ReceiptPath, $plan.PlanPath)
    $snapshot = Get-PreflightTestSnapshot -Paths $trackedPaths
    $firstPreflight = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $plan.PlanSha256 -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 30 -CaseName 'preflight-pass'
    Assert-PreflightReceipt -Invocation $firstPreflight -ExpectedResult 'PASS' -ExpectedExitCode 0 -ExpectedChildExitCode 0 -ExpectedTimedOut $false -StageRoot $stageRoot
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    $wrongPlan = ('0' * 64)
    if ($plan.PlanSha256 -ceq $wrongPlan) { $wrongPlan = ('f' * 64) }
    $failedPreflight = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $wrongPlan -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 30 -CaseName 'preflight-wrong-plan'
    Assert-PreflightReceipt -Invocation $failedPreflight -ExpectedResult 'FAIL' -ExpectedExitCode 1 -ExpectedChildExitCode 1 -ExpectedTimedOut $false -StageRoot $stageRoot
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    $preflightDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $wrongManifest = ('0' * 64)
    if ($manifestSha256 -ceq $wrongManifest) { $wrongManifest = ('f' * 64) }
    $wrongBinding = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $plan.PlanSha256 -StageRoot $stageRoot -ManifestSha256 $wrongManifest -TimeoutSeconds 30 -CaseName 'preflight-wrong-stage'
    $preflightDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    Assert-PreflightTest ($wrongBinding.ExitCode -ne 0 -and $null -eq $wrongBinding.Document -and $preflightDirectoriesAfter.Count -eq $preflightDirectoriesBefore.Count) 'Invalid external stage pin was not rejected before output.'
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    $timeoutPreflight = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $plan.PlanSha256 -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 1 -SyntheticDelaySeconds 10 -CaseName 'preflight-child-timeout'
    Assert-PreflightReceipt -Invocation $timeoutPreflight -ExpectedResult 'TIMEOUT' -ExpectedExitCode 124 -ExpectedChildExitCode $null -ExpectedTimedOut $true -StageRoot $stageRoot
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    $parentTimeoutDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $parentTimeout = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $plan.PlanSha256 -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 30 -SyntheticDelaySeconds 10 -HostDeadlineSeconds 2 -ExpectedHostTimeout -CaseName 'preflight-parent-deadline'
    $parentTimeoutWaitPass = (
        $parentTimeout.WaitException -is [Stcvrc.CvrNativeProcessException] -and
        $parentTimeout.WaitException.Reason -ceq 'operation-timeout' -and
        [bool]$parentTimeout.WaitException.TimedOut
    )
    Write-Host ('STCVRC_PREFLIGHT_TIMEOUT_CHECK case=preflight-parent-deadline check=bounded-wait result={0}' -f $(if ($parentTimeoutWaitPass) { 'PASS' } else { 'FAIL' }))
    Assert-PreflightTest $parentTimeoutWaitPass 'Parent deadline did not produce the expected bounded process-tree timeout.'

    $parentTimeoutCleanup = $parentTimeout.CleanupResult
    $parentTimeoutJobResult = if ($parentTimeoutCleanup) { $parentTimeoutCleanup.result } else { $null }
    $parentTimeoutRootExited = if ($parentTimeoutJobResult) { [bool]$parentTimeoutJobResult.RootExited } else { $false }
    $parentTimeoutActiveProcesses = if ($parentTimeoutJobResult) { [uint64]$parentTimeoutJobResult.ActiveProcesses } else { [uint64]::MaxValue }
    $parentTimeoutCleanupPass = (
        [bool]$parentTimeout.CleanupConfirmed -and
        $parentTimeoutRootExited -and
        $parentTimeoutActiveProcesses -eq 0 -and
        $parentTimeout.ProgressPhase -ceq 'child-wait'
    )
    Write-Host ('STCVRC_PREFLIGHT_TIMEOUT_CHECK case=preflight-parent-deadline check=tree-closure phase={0} result={1}' -f $parentTimeout.ProgressPhase,$(if ($parentTimeoutCleanupPass) { 'PASS' } else { 'FAIL' }))

    $parentTimeoutOutputState = 'tree-stop-unconfirmed'
    $parentTimeoutResultPresent = $null
    $parentTimeoutDirectoryRemoved = $false
    if ($parentTimeoutCleanupPass) {
        try {
            $parentTimeoutDirectoriesAfterWait = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
            $parentTimeoutNewDirectories = @($parentTimeoutDirectoriesAfterWait | Where-Object { $parentTimeoutDirectoriesBefore -notcontains $_ })
            if ($parentTimeoutNewDirectories.Count -eq 1) {
                $parentTimeoutDirectory = [IO.Path]::GetFullPath([string]$parentTimeoutNewDirectories[0])
                $localRootPrefix = [IO.Path]::GetFullPath($localRoot).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
                if ($parentTimeoutDirectory.StartsWith($localRootPrefix,[StringComparison]::OrdinalIgnoreCase) -and
                    [IO.Path]::GetFileName($parentTimeoutDirectory) -match '^preflight-idle-[0-9a-f]{32}$') {
                    $null = Assert-CvrIdleCaptureAcl -Path $parentTimeoutDirectory -Directory
                    $parentTimeoutResultPath = Join-Path $parentTimeoutDirectory 'result.json'
                    $parentTimeoutResultPresent = Test-Path -LiteralPath $parentTimeoutResultPath -PathType Leaf
                    $parentTimeoutEmpty = @(Get-ChildItem -LiteralPath $parentTimeoutDirectory -Force -ErrorAction Stop).Count -eq 0
                    if (-not $parentTimeoutResultPresent -and $parentTimeoutEmpty) {
                        Remove-Item -LiteralPath $parentTimeoutDirectory -Force -ErrorAction Stop
                        $parentTimeoutDirectoryRemoved = -not (Test-Path -LiteralPath $parentTimeoutDirectory)
                        $parentTimeoutOutputState = if ($parentTimeoutDirectoryRemoved) { 'empty-removed' } else { 'empty-remove-failed' }
                    } elseif ($parentTimeoutResultPresent) {
                        $parentTimeoutOutputState = 'result-present'
                    } else {
                        $parentTimeoutOutputState = 'unexpected-content'
                    }
                } else {
                    $parentTimeoutOutputState = 'directory-identity-mismatch'
                }
            } elseif ($parentTimeoutNewDirectories.Count -eq 0) {
                $parentTimeoutOutputState = 'missing'
                $parentTimeoutResultPresent = $false
            } else {
                $parentTimeoutOutputState = 'multiple'
            }
        } catch {
            $parentTimeoutOutputState = 'inspection-failed'
            $parentTimeoutResultPresent = $null
            $parentTimeoutDirectoryRemoved = $false
        }
    }
    $parentTimeoutDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $parentTimeoutOutputPass = (
        $parentTimeoutOutputState -ceq 'empty-removed' -and
        ($parentTimeoutResultPresent -is [bool] -and -not [bool]$parentTimeoutResultPresent) -and
        $parentTimeoutDirectoryRemoved -and
        $parentTimeoutDirectoriesAfter.Count -eq $parentTimeoutDirectoriesBefore.Count
    )
    $parentTimeoutResultText = if ($parentTimeoutResultPresent -is [bool]) { $parentTimeoutResultPresent.ToString().ToLowerInvariant() } else { 'unknown' }
    Write-Host ('STCVRC_PREFLIGHT_TIMEOUT_CHECK case=preflight-parent-deadline check=no-output-cleanup preflight_dir={0} result_present={1} directory_removed={2} result={3}' -f
        $parentTimeoutOutputState,$parentTimeoutResultText,$parentTimeoutDirectoryRemoved.ToString().ToLowerInvariant(),$(if ($parentTimeoutOutputPass) { 'PASS' } else { 'FAIL' }))
    Assert-PreflightTest $parentTimeoutOutputPass 'Parent timeout left a receipt or synthetic output directory.'
    Assert-PreflightTestSnapshot $snapshot $trackedPaths
    Write-Host ('STCVRC_PREFLIGHT_TIMEOUT_FIXTURE result=PASS case=preflight-parent-deadline phase={0} readiness_ms={1} wait_ms={2} elapsed_ms={3} treeStopped=true rootExited={4} activeProcesses={5} preflight_dir={6} result_present={7} directory_removed={8} outputs=unchanged' -f
        $parentTimeout.ProgressPhase,$parentTimeout.ReadinessMilliseconds,$parentTimeout.OperationMilliseconds,$parentTimeout.ElapsedMilliseconds,$parentTimeoutRootExited.ToString().ToLowerInvariant(),$parentTimeoutActiveProcesses,$parentTimeoutOutputState,$parentTimeoutResultText,$parentTimeoutDirectoryRemoved.ToString().ToLowerInvariant())

    # Issue 124: exercise the public staged transaction with real Capture, Plan, and Preflight receipts.
    $operatorPreflightReceiptPath = Join-Path (Join-Path $localRoot ('preflight-idle-' + [string]$validOperatorResult.receiptId)) 'result.json'
    $issue124Targets = @(`
        $guiPath, $serviceExePath, $programFilesPath, $serviceCorePath,`
        $operatorCaptureReceipt.rollbackState.gui.backup,`
        $operatorCaptureReceipt.rollbackState.serviceExe.backup,`
        $operatorCaptureReceipt.corePair.programFiles.backup,`
        $operatorCaptureReceipt.corePair.service.backup`
    ) + @($operatorCaptureReceipt.rollbackState.legacyState.files | Where-Object { $_.present } | ForEach-Object { [string]$_.path }) + @($issue136ActiveOwnerPath,$issue136DesiredStatePath)
    $issue124Before = Get-PreflightTestSnapshot -Paths $issue124Targets
    $issue124State = @{
        ActionCalls = 0
        RestoreCalls = 0
        VerifyCalls = 0
        ActionSnapshot = $null
        StopException = $null
        CallbackFunctions = $null
        CreatedStopException = $null
    }
    $issue124RuntimeState = @{
        ServiceReads = 0
        ProcessSnapshotReads = 0
        StopRequests = 0
        DeleteRequests = 0
        ProcessTreeStopCalls = 0
        MutationCalls = 0
        ServiceProcessId = 12400
        ServicePath = [IO.Path]::GetFullPath($serviceExePath)
        ServiceSha256 = ('a' * 64)
        CurrentOwner = 'S-1-5-21-111111111-222222222-333333333-12402'
        CreationUtc = [DateTime]::UtcNow.AddMinutes(-5)
        GuiPath = $guiPath
        MutationMarker = Join-Path $fixtureRoot 'unexpected-issue124-mutation'
    }
    $issue124RuntimeState.ServiceRecord = [PSCustomObject]@{
        State = 'Running'
        ProcessId = $issue124RuntimeState.ServiceProcessId
        ConfiguredPath = $issue124RuntimeState.ServicePath
        Sha256 = $issue124RuntimeState.ServiceSha256
        StartName = 'LocalSystem'
    }
    $issue124RuntimeState.UnconfirmedServiceRecord = [PSCustomObject]@{
        State = 'Start Pending'
        ProcessId = $issue124RuntimeState.ServiceProcessId
        ConfiguredPath = $issue124RuntimeState.ServicePath
        Sha256 = $issue124RuntimeState.ServiceSha256
        StartName = 'LocalSystem'
    }
    $issue124RuntimeState.ProcessRow = [PSCustomObject]@{
        Name = 'clash-verge-service.exe'
        ProcessId = $issue124RuntimeState.ServiceProcessId
        ParentProcessId = 1
        CreationUtc = $issue124RuntimeState.CreationUtc
        ExecutablePath = $issue124RuntimeState.ServicePath
    }
    $issue124RuntimeOverrides = @{
        'Get-CvrRuntimeServiceRecord' = {
            $issue124RuntimeState.ServiceReads++
            if ($issue124RuntimeState.ServiceReads -le 2) { return $issue124RuntimeState.ServiceRecord }
            return $issue124RuntimeState.UnconfirmedServiceRecord
        }.GetNewClosure()
        'Get-CvrRuntimeCurrentProcessOwner' = {
            return [string]$issue124RuntimeState.CurrentOwner
        }.GetNewClosure()
        'Get-CvrRuntimeProcessSnapshot' = {
            $issue124RuntimeState.ProcessSnapshotReads++
            return $issue124RuntimeState.ProcessRow
        }.GetNewClosure()
        'Assert-CvrRuntimeOwnedProcessRow' = {
            param($Process, $ServiceRecord, $CurrentOwner)
            return [bool]$true
        }.GetNewClosure()
        'Get-CvrRuntimeProcessTree' = {
            param($Root, $Snapshot, $ServiceRecord, $CurrentOwner)
            return [PSCustomObject]@{
                ProcessId = [int]$Root.ProcessId
                CreationUtc = [DateTime]$Root.CreationUtc
                Name = [string]$Root.Name
                ExecutablePath = [string]$Root.ExecutablePath
            }
        }.GetNewClosure()
        'Invoke-CvrRuntimeJob' = {
            param([Parameter(Mandatory = $true)][string]$Role)
            if ($Role -ceq 'sc-stop') {
                $issue124RuntimeState.StopRequests++
            } elseif ($Role -ceq 'sc-delete') {
                $issue124RuntimeState.DeleteRequests++
            } else {
                throw 'Unexpected synthetic SCM operation.'
            }
            return [PSCustomObject]@{ ExitCode = 0 }
        }.GetNewClosure()
        'Stop-CvrRuntimeProcessTree' = {
            param($Root, $Identities, $ServiceRecord, $CurrentOwner)
            $issue124RuntimeState.ProcessTreeStopCalls++
            throw 'Unexpected synthetic process-tree stop.'
        }.GetNewClosure()
        'Get-PreflightTestSnapshot' = {
            param([string[]]$Paths)
            $snapshot = [ordered]@{}
            foreach ($path in $Paths) {
                $snapshot[$path] = [PSCustomObject]@{
                    Sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                    Sddl = (Get-Acl -LiteralPath $path -ErrorAction Stop).Sddl
                }
            }
            return $snapshot
        }.GetNewClosure()
    }
    $issue124RestoreMarker = Join-Path $fixtureRoot 'unexpected-issue124-restore'
    $issue124VerifyMarker = Join-Path $fixtureRoot 'unexpected-issue124-verify'
    $issue124RefreshObservation = {
        param($freshCapture)
        return [PSCustomObject]@{
            SampledAtUtc = [DateTime]::UtcNow
            Observation = $freshCapture.idleObservation
            Observer = $freshCapture.rollbackState.observer
        }
    }.GetNewClosure()
    $issue124Transaction = @{
        CaptureReceiptPath = $operatorCaptureReceiptPath
        PlanPath = $operatorPlanPath
        PreflightReceiptPath = $operatorPreflightReceiptPath
        ExpectedPlanSha256 = [string]$validOperatorResult.planSha256
        ExpectedStageRoot = $stageRoot
        ExpectedPackageManifestSha256 = $manifestSha256
        ExpectedTargetIdentity = $targetIdentity
        ExpectedPins = $expectedPins
        RefreshObservationScript = $issue124RefreshObservation
        CallbackFunctionOverrides = $issue124RuntimeOverrides
        CallbackState = $issue124State
        ActionScript = {
            param($context)
            $issue124State.ActionCalls++
            $stopScript = { Stop-CvrRunnerRuntime }
            $mutationScript = {
                param($runtimeState)
                $runtimeState.MutationCalls++
                [IO.File]::WriteAllText([string]$runtimeState.MutationMarker, 'unexpected dependent mutation')
                [IO.File]::WriteAllBytes([string]$runtimeState.GuiPath, [byte[]]@(9, 9, 9, 124))
            }.GetNewClosure()
            try {
                Invoke-CvrIdleStoppedMutation -StopScript $stopScript -MutationScript $mutationScript -CallbackFunctions $issue124State.CallbackFunctions -MutationArguments @($issue124RuntimeState)
            } catch {
                $issue124State.StopException = $_.Exception.GetBaseException()
                $issue124State.ActionSnapshot = Get-PreflightTestSnapshot -Paths $issue124Targets
                throw
            }
            $issue124State.ActionSnapshot = Get-PreflightTestSnapshot -Paths $issue124Targets
            throw 'Synthetic SCM refusal unexpectedly continued through the stopped mutation.'
        }.GetNewClosure()
        CandidateCheckScript = { return [bool]$true }
        RestoreScript = {
            param($context, $actionResult)
            $issue124State.RestoreCalls++
            [IO.File]::WriteAllText($issue124RestoreMarker, 'unexpected dependent restore')
            return 'unexpected-restore'
        }.GetNewClosure()
        VerifyScript = {
            param($context, $restoreResult, $actionResult)
            $issue124State.VerifyCalls++
            [IO.File]::WriteAllText($issue124VerifyMarker, 'unexpected dependent verify')
            return [bool]$true
        }.GetNewClosure()
    }
    function Invoke-PreflightTransactionInStageScope {
        param(
            [System.Collections.IDictionary]$Transaction,
            [Parameter(Mandatory = $true)][string]$StagedNetworkLabRoot
        )
        $moduleName = 'CvrIssue124IsolatedScope'
        $module = New-Module -Name $moduleName -ArgumentList @($StagedNetworkLabRoot, $PSScriptRoot) -ScriptBlock {
            param([string]$StagedNetworkLabRoot, [string]$TestSourceRoot)
            $script:stagedNetworkLabRoot = $StagedNetworkLabRoot
            $script:testSourceRoot = $TestSourceRoot
            function InvokeStagedPreflightTransaction {
                param([System.Collections.IDictionary]$Transaction)
                . (Join-Path $script:testSourceRoot 'windows_native_waits.ps1')
                foreach ($name in @(
                    'windows_core_preimage_paths.ps1',
                    'windows_idle_baseline_guard.ps1',
                    'windows_legacy_state_transaction.ps1',
                    'windows_idle_transaction.ps1',
                    'windows_idle_service_state.ps1',
                    'windows_idle_capture_operator.ps1',
                    'windows_idle_target_runtime.ps1'
                )) { . (Join-Path $script:stagedNetworkLabRoot $name) }
                . (Join-Path $script:stagedNetworkLabRoot 'windows_idle_preflight_target_operator.ps1')
                $callbackFunctions = Get-CvrIdleCallbackFunctionContext
                if ($Transaction.CallbackFunctionOverrides -is [System.Collections.IDictionary]) {
                    foreach ($functionName in $Transaction.CallbackFunctionOverrides.Keys) {
                        if ([string]$functionName -notmatch '^[A-Za-z][A-Za-z0-9-]{0,127}$' -or
                            $Transaction.CallbackFunctionOverrides[$functionName] -isnot [scriptblock]) {
                            throw 'Synthetic callback override is invalid.'
                        }
                        $callbackFunctions[[string]$functionName] = $Transaction.CallbackFunctionOverrides[$functionName]
                    }
                }
                $Transaction.CallbackFunctions = $callbackFunctions
                if ($Transaction.CallbackState -is [System.Collections.IDictionary]) {
                    $Transaction.CallbackState['CallbackFunctions'] = $callbackFunctions
                    if ($Transaction.CallbackState.Contains('LegacyFixture')) {
                        $script:legacyStateFixture = $Transaction.CallbackState['LegacyFixture']
                    }
                    $nativeExceptionFactory = $callbackFunctions['New-CvrNativeProcessException']
                    if ($nativeExceptionFactory -is [scriptblock]) {
                        $callbackState = $Transaction.CallbackState
                        $callbackFunctions['New-CvrNativeProcessException'] = {
                            param(
                                [string]$Role,
                                [string]$Reason,
                                [bool]$TreeStopped,
                                [bool]$TimedOut,
                                [Nullable[int]]$ExitCode = $null,
                                [long]$ElapsedMilliseconds = 0
                            )
                            $exception = & $nativeExceptionFactory -Role $Role -Reason $Reason -TreeStopped $TreeStopped -TimedOut $TimedOut -ExitCode $ExitCode -ElapsedMilliseconds $ElapsedMilliseconds
                            if ($Role -ceq 'sc-stop' -and $Reason -ceq 'runner-stop-unconfirmed') {
                                $callbackState['CreatedStopException'] = $exception
                            }
                            return $exception
                        }.GetNewClosure()
                    }
                }
                if ($Transaction.RuntimeFunctionOverrides -is [System.Collections.IDictionary]) {
                    foreach ($functionName in $Transaction.RuntimeFunctionOverrides.Keys) {
                        if ([string]$functionName -notmatch '^[A-Za-z][A-Za-z0-9-]{0,127}$' -or
                            $Transaction.RuntimeFunctionOverrides[$functionName] -isnot [scriptblock]) {
                            throw 'Synthetic runtime function override is invalid.'
                        }
                        $callbackFunctions[[string]$functionName] = $Transaction.RuntimeFunctionOverrides[$functionName]
                    }
                }
                if (-not $callbackFunctions.Contains('Assert-CvrIdleTargetCapture')) { throw 'Stage callback context omitted capture assertion.' }
                $operatorTransaction = @{}
                foreach ($transactionKey in $Transaction.Keys) {
                    if ([string]$transactionKey -cne 'CallbackFunctionOverrides' -and
                        [string]$transactionKey -cne 'CallbackState' -and
                        [string]$transactionKey -cne 'RuntimeFunctionOverrides') {
                        $operatorTransaction[[string]$transactionKey] = $Transaction[$transactionKey]
                    }
                }
                return Invoke-CvrIdlePreflightTargetTransaction @operatorTransaction
            }
            Export-ModuleMember -Function InvokeStagedPreflightTransaction
        }
        try {
            $moduleApi = Import-Module -ModuleInfo $module -AsCustomObject -Force -ErrorAction Stop
            return $moduleApi.InvokeStagedPreflightTransaction($Transaction)
        } finally {
            Remove-Module -Name $moduleName -Force -ErrorAction SilentlyContinue
        }
    }
    $captureAssertFunction = 'Function:\Assert-CvrIdleTargetCapture'
    # A false-to-false desired-state generation change after Capture must block the live handoff before Action.
    $issue136DriftState = @{ ActionCalls=0; RestoreCalls=0; VerifyCalls=0 }
    $issue136DriftBaseline = [byte[]]$script:issue136DesiredStateBaseline
    try {
        Write-CvrIdleServiceIntentFixture -CoreShouldBeRunning $false -DesiredGeneration 2
        $issue136DriftBefore = Get-PreflightTestSnapshot -Paths $issue124Targets
        $issue136DriftTransaction = @{}
        foreach ($key in $issue124Transaction.Keys) { $issue136DriftTransaction[$key] = $issue124Transaction[$key] }
        $issue136DriftTransaction.CallbackFunctionOverrides = @{}
        $issue136DriftTransaction.RuntimeFunctionOverrides = @{}
        $issue136DriftTransaction.CallbackState = $issue136DriftState
        $issue136DriftTransaction.ActionScript = {
            param($context)
            $issue136DriftState.ActionCalls++
            return [PSCustomObject]@{ result='unexpected-action' }
        }.GetNewClosure()
        $issue136DriftTransaction.RestoreScript = {
            param($context,$actionResult)
            $issue136DriftState.RestoreCalls++
            return 'unexpected-restore'
        }.GetNewClosure()
        $issue136DriftTransaction.VerifyScript = {
            param($context,$restoreResult,$actionResult)
            $issue136DriftState.VerifyCalls++
            return [bool]$true
        }.GetNewClosure()
        $issue136DriftResult = $null
        $issue136DriftError = $null
        try {
            $issue136DriftResult = Invoke-PreflightTransactionInStageScope -Transaction $issue136DriftTransaction -StagedNetworkLabRoot $networkLabStageRoot
        } catch { $issue136DriftError = $_.Exception.GetBaseException() }
        $issue136DriftReason = if ($issue136DriftError -and [string]$issue136DriftError.Message -ceq 'Idle service desired state changed since Capture.') { 'service-state-drift' } elseif ($issue136DriftError) { 'unexpected' } else { 'none' }
        $issue136DriftAfter = Get-PreflightTestSnapshot -Paths $issue124Targets
        $issue136DriftStatePreserved = $true
        foreach ($path in $issue124Targets) {
            if ($issue136DriftBefore[$path].Sha256 -cne $issue136DriftAfter[$path].Sha256 -or
                $issue136DriftBefore[$path].Sddl -cne $issue136DriftAfter[$path].Sddl) { $issue136DriftStatePreserved = $false }
        }
        $issue136DriftBlocked = (
            $issue136DriftReason -ceq 'service-state-drift' -and
            $issue136DriftState.ActionCalls -eq 0 -and
            $issue136DriftState.RestoreCalls -eq 0 -and
            $issue136DriftState.VerifyCalls -eq 0 -and
            $issue136DriftStatePreserved
        )
        Write-Host ('STCVRC_CASE issue=136 case=false-intent-preflight-drift result={0} actionCalls={1} restoreCalls={2} verifyCalls={3} statePreserved={4} reason={5}' -f
            $(if ($issue136DriftBlocked) { 'PASS' } else { 'FAIL' }),
            $issue136DriftState.ActionCalls,$issue136DriftState.RestoreCalls,$issue136DriftState.VerifyCalls,
            $issue136DriftStatePreserved,$issue136DriftReason
        )
        if (-not $issue136DriftBlocked) { $issue136Failures.Add('false-intent-preflight-drift') }
    } finally {
        [IO.File]::WriteAllBytes($script:issue136DesiredStatePath,$issue136DriftBaseline)
    }
    if (-not (Test-Path -LiteralPath $captureAssertFunction)) { throw 'Scope fixture could not find the shared capture assertion.' }
    Remove-Item -LiteralPath $captureAssertFunction -ErrorAction Stop
    $issue124Result = $null
    $issue124CallError = $null
    try {
        try { $issue124Result = Invoke-PreflightTransactionInStageScope -Transaction $issue124Transaction -StagedNetworkLabRoot $networkLabStageRoot }
        catch { $issue124CallError = $_.Exception }
    } finally {
        . (Join-Path $PSScriptRoot 'windows_idle_transaction.ps1')
    }
    if ($issue124State.ActionCalls -ne 1) {
        throw 'Public issue 124 fixture failed before the action callback.'
    }
    $issue124After = Get-PreflightTestSnapshot -Paths $issue124Targets
    $issue124StatePreserved = $true
    $issue124NoDependentMutation = $true
    foreach ($path in $issue124Targets) {
        if ($issue124State.ActionSnapshot[$path].Sha256 -cne $issue124After[$path].Sha256 -or
            $issue124State.ActionSnapshot[$path].Sddl -cne $issue124After[$path].Sddl) { $issue124StatePreserved = $false }
        if ($issue124State.ActionSnapshot[$path].Sha256 -cne $issue124Before[$path].Sha256 -or
            $issue124State.ActionSnapshot[$path].Sddl -cne $issue124Before[$path].Sddl) { $issue124NoDependentMutation = $false }
    }
    $issue124RestoreMarkerExists = Test-Path -LiteralPath $issue124RestoreMarker
    $issue124VerifyMarkerExists = Test-Path -LiteralPath $issue124VerifyMarker
    $issue124MutationMarkerExists = Test-Path -LiteralPath $issue124RuntimeState.MutationMarker
    $issue124ErrorType = if ($issue124CallError) { $issue124CallError.GetBaseException().GetType().Name } else { $null }
    $issue124StopException = $issue124State.StopException
    $issue124StopTyped = (
        $issue124StopException -is [Stcvrc.CvrNativeProcessException] -and
        [object]::ReferenceEquals($issue124StopException, $issue124State.CreatedStopException) -and
        [string]$issue124StopException.Role -ceq 'sc-stop' -and
        [string]$issue124StopException.Reason -ceq 'runner-stop-unconfirmed' -and
        -not [bool]$issue124StopException.TreeStopped
    )
    $issue124RuntimeAdapterPass = (
        $issue124RuntimeState.ServiceReads -eq 3 -and
        $issue124RuntimeState.ProcessSnapshotReads -eq 2 -and
        $issue124RuntimeState.StopRequests -eq 1 -and
        $issue124RuntimeState.DeleteRequests -eq 0 -and
        $issue124RuntimeState.ProcessTreeStopCalls -eq 0 -and
        $issue124RuntimeState.MutationCalls -eq 0
    )
    $issue124RestoreSuppressed = (
        $issue124Result -and
        $issue124Result.status -ceq 'RESTORE_FAILED' -and
        $issue124Result.actionErrorType -ceq 'CvrNativeProcessException' -and
        $issue124Result.actionFailurePhase -ceq 'action' -and
        $issue124State.RestoreCalls -eq 0 -and
        $issue124State.VerifyCalls -eq 0 -and
        -not $issue124RestoreMarkerExists -and
        -not $issue124VerifyMarkerExists
    )
    $issue124PublicStopPass = (
        $issue124StopTyped -and
        $issue124RuntimeAdapterPass -and
        $issue124RestoreSuppressed -and
        $issue124NoDependentMutation -and
        -not $issue124MutationMarkerExists -and
        $issue124StatePreserved
    )
    $issue124Summary = 'status={0} actionType={1} callError={2} stopType={3} stopRole={4} treeStopped={5} serviceReads={6} stopRequests={7} deleteRequests={8} mutationCalls={9} restoreCalls={10} verifyCalls={11} noDependentMutation={12} statePreserved={13}' -f
        $(if ($issue124Result) { $issue124Result.status } else { '<no-result>' }),
        $(if ($issue124Result) { $issue124Result.actionErrorType } else { '<none>' }),
        $issue124ErrorType,
        $(if ($issue124StopException) { $issue124StopException.GetType().Name } else { '<none>' }),
        $(if ($issue124StopException) { [string]$issue124StopException.Role } else { '<none>' }),
        $(if ($issue124StopException) { [bool]$issue124StopException.TreeStopped } else { '<none>' }),
        $issue124RuntimeState.ServiceReads,$issue124RuntimeState.StopRequests,$issue124RuntimeState.DeleteRequests,
        $issue124RuntimeState.MutationCalls,$issue124State.RestoreCalls,$issue124State.VerifyCalls,
        $issue124NoDependentMutation,$issue124StatePreserved
    Write-Host ('Issue 124 public transaction fixture: ' + $issue124Summary)
    Write-Host ('STCVRC_CASE issue=124 case=public-scm-stop-refusal result={0} stopTyped={1} stopRole={2} stopReason={3} treeStopped={4} serviceReads={5} stopRequests={6} deleteRequests={7} processTreeStopCalls={8} mutationCalls={9} restoreCalls={10} verifyCalls={11} noDependentMutation={12} statePreserved={13}' -f
        $(if ($issue124PublicStopPass) { 'PASS' } else { 'FAIL' }),
        $issue124StopTyped,
        $(if ($issue124StopException) { [string]$issue124StopException.Role } else { '<none>' }),
        $(if ($issue124StopException) { [string]$issue124StopException.Reason } else { '<none>' }),
        $(if ($issue124StopException) { [bool]$issue124StopException.TreeStopped } else { '<none>' }),
        $issue124RuntimeState.ServiceReads,$issue124RuntimeState.StopRequests,$issue124RuntimeState.DeleteRequests,
        $issue124RuntimeState.ProcessTreeStopCalls,$issue124RuntimeState.MutationCalls,
        $issue124State.RestoreCalls,$issue124State.VerifyCalls,$issue124NoDependentMutation,$issue124StatePreserved
    )
    try {
        Assert-PreflightTest $issue124PublicStopPass ('Typed unconfirmed SCM stop did not block the real stopped-mutation adapter and dependent transaction callbacks: ' + $issue124Summary)
    } finally {
        $null = Restore-CvrIdleFilePreimage -Entry $operatorCaptureReceipt.rollbackState.gui -Role 'gui' -ExpectedPath $guiPath -ExpectedLocalRoot $localRoot -ExpectedDirectory $programFilesDirectory -ExpectedSha256 $expectedPins.gui258
        Assert-PreflightTestSnapshot $issue124Before $issue124Targets
        Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'issue 124 wrapper fixture cleanup'
    }
    # Issue 124: a typed recovery installer refusal must stop before the next restore operation.
    $installerRestoreState = @{
        ActionCalls = 0
        InstallerCalls = 0
        NextOperationCalls = 0
        RestoreCalls = 0
        VerifyCalls = 0
        ObservedException = $null
        ExpectedException = $null
        OrdinaryErrorCount = 0
        OrdinaryErrorType = '<none>'
        TypedErrorCount = 0
    }
    $installerRestoreState.ExpectedException = New-CvrNativeProcessException -Role 'installer-2.5.8' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    $installerRestoreTransaction = @{}
    foreach ($transactionKey in $issue124Transaction.Keys) { $installerRestoreTransaction[$transactionKey] = $issue124Transaction[$transactionKey] }
    $installerRestoreTransaction.CallbackState = $installerRestoreState
    $installerRestoreTransaction.ActionScript = {
        param($context)
        $installerRestoreState.ActionCalls++
        return [PSCustomObject]@{ result='synthetic-action-complete' }
    }.GetNewClosure()
    $installerRestoreTransaction.RestoreScript = {
        param($context, $actionResult)
        $installerRestoreState.RestoreCalls++
        $ordinaryErrors = [Collections.Generic.List[string]]::new()
        $ordinaryErrors.Add('fixture:marker')
        $ordinaryCountBefore = $ordinaryErrors.Count
        $ordinaryInstallerScript = { throw 'Synthetic ordinary installer failure.' }
        $null = Invoke-CvrIdleRecoveryInstallerAttempt -InstallerScript $ordinaryInstallerScript -RestoreErrors $ordinaryErrors
        $installerRestoreState.OrdinaryErrorCount = $ordinaryErrors.Count - $ordinaryCountBefore
        if ($installerRestoreState.OrdinaryErrorCount -gt 0) { $installerRestoreState.OrdinaryErrorType = [string]$ordinaryErrors[$ordinaryErrors.Count - 1] }
        $typedErrors = [Collections.Generic.List[string]]::new()
        $typedErrors.Add('fixture:marker')
        $typedCountBefore = $typedErrors.Count
        $typedInstallerScript = {
            $installerRestoreState.InstallerCalls++
            throw $installerRestoreState.ExpectedException
        }.GetNewClosure()
        try {
            $null = Invoke-CvrIdleRecoveryInstallerAttempt -InstallerScript $typedInstallerScript -RestoreErrors $typedErrors
        } catch {
            $installerRestoreState.ObservedException = $_.Exception.GetBaseException()
            $installerRestoreState.TypedErrorCount = $typedErrors.Count - $typedCountBefore
            throw
        }
        $installerRestoreState.TypedErrorCount = $typedErrors.Count - $typedCountBefore
        $installerRestoreState.NextOperationCalls++
        return 'synthetic-installer-recovery'
    }.GetNewClosure()
    $installerRestoreTransaction.VerifyScript = {
        param($context, $restoreResult, $actionResult)
        $installerRestoreState.VerifyCalls++
        return [bool]$true
    }.GetNewClosure()
    $installerRestoreResult = $null
    $installerRestoreCallError = $null
    try { $installerRestoreResult = Invoke-PreflightTransactionInStageScope -Transaction $installerRestoreTransaction -StagedNetworkLabRoot $networkLabStageRoot }
    catch { $installerRestoreCallError = $_.Exception.GetBaseException() }
    $installerExceptionPreserved = [object]::ReferenceEquals($installerRestoreState.ObservedException, $installerRestoreState.ExpectedException)
    $installerOrdinaryRestorePreserved = $installerRestoreState.OrdinaryErrorCount -eq 1 -and $installerRestoreState.OrdinaryErrorType -ceq 'installer:RuntimeException'
    $installerNoDependentOperation = $installerRestoreState.NextOperationCalls -eq 0 -and $installerRestoreState.VerifyCalls -eq 0 -and $installerRestoreState.TypedErrorCount -eq 0
    $installerRestorePass = (
        $installerRestoreResult -and
        $installerRestoreResult.status -ceq 'RESTORE_FAILED' -and
        [string]$installerRestoreResult.restoreErrorType -ceq 'CvrNativeProcessException' -and
        $installerExceptionPreserved -and
        $installerOrdinaryRestorePreserved -and
        $installerNoDependentOperation -and
        $installerRestoreState.InstallerCalls -eq 1
    )
    Write-Host ('STCVRC_CASE issue=124 case=recovery-installer-stop-refusal result={0} typedError={1} nextOperations={2} restoreCalls={3} verifyCalls={4} ordinaryRestore={5} typePreserved={6} callError={7}' -f
        $(if ($installerRestorePass) { 'PASS' } else { 'FAIL' }),
        $(if ($installerRestoreState.ObservedException) { $installerRestoreState.ObservedException.GetType().Name } else { '<none>' }),
        $installerRestoreState.NextOperationCalls,$installerRestoreState.RestoreCalls,$installerRestoreState.VerifyCalls,
        $installerOrdinaryRestorePreserved,$installerExceptionPreserved,
        $(if ($installerRestoreCallError) { $installerRestoreCallError.GetType().Name } else { '<none>' })
    )

    # Issue 124: a typed service-core helper stop refusal must survive the legacy rollback wrapper.
    $coreHelperState = @{
        ActionCalls = 0
        RuntimeJobCalls = 0
        RuntimeJobRole = '<none>'
        RestoreCalls = 0
        VerifyCalls = 0
        ObservedException = $null
        LegacyFixture = $legacyFixture
        ExpectedException = $null
    }
    $coreHelperState.ExpectedException = New-CvrNativeProcessException -Role 'helper-2.5.8' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    $coreHelperOverrides = @{
        'Assert-NoService' = { return [bool]$true }.GetNewClosure()
        'Assert-NoCvrProcesses' = { return [bool]$true }.GetNewClosure()
        'Get-CvrRuntimeServiceRecord' = { return $null }.GetNewClosure()
        'Get-CvrRuntimeCurrentProcessOwner' = { return $null }.GetNewClosure()
        'Get-CvrRuntimeProcessSnapshot' = { return @() }.GetNewClosure()
        'Get-CvrCorePairPreimage' = {
            param([string]$InstallDirectory, [string]$BackupRoot)
            return $coreHelperState.CorePairPreimage
        }.GetNewClosure()
        'Invoke-CvrRuntimeJob' = {
            param([string]$Role, [string[]]$InstallerArguments = @(), [string]$CorePath, [string]$CoreSha256)
            $coreHelperState.RuntimeJobCalls++
            $coreHelperState.RuntimeJobRole = [string]$Role
            if ($Role -ceq 'helper-2.5.8-core') { throw $coreHelperState.ExpectedException }
            throw 'Unexpected synthetic runtime job.'
        }.GetNewClosure()
    }
    $coreHelperTransaction = @{}
    foreach ($transactionKey in $issue124Transaction.Keys) { $coreHelperTransaction[$transactionKey] = $issue124Transaction[$transactionKey] }
    $coreHelperTransaction.CallbackFunctionOverrides = $coreHelperOverrides
    $coreHelperTransaction.CallbackState = $coreHelperState
    $coreHelperTransaction.ActionScript = {
        param($context)
        $coreHelperState.ActionCalls++
        $null = Initialize-CvrIdleTargetRuntime -Context $context -ExpectedCandidateGuiSha256 ([string]$expectedPins.gui258) -ExpectedCandidateServiceExeSha256 ([string]$candidateServiceSha)
        $coreHelperState.CorePairPreimage = $context.Capture.corePair
        try {
            $null = Invoke-CvrStateTransaction -Phase 'issue 124 core-helper refusal' -HelperVersion '2.5.8' -InstallDirectory ([string]$context.Capture.installDirectory) -PreserveCorePair -Action {
                throw 'Synthetic ordinary action failure before core rollback.'
            }
        } catch {
            $coreHelperState.ObservedException = $_.Exception.GetBaseException()
            throw
        }
        throw 'Synthetic typed core-helper refusal unexpectedly returned.'
    }.GetNewClosure()
    $coreHelperTransaction.RestoreScript = {
        param($context, $actionResult)
        $coreHelperState.RestoreCalls++
        return 'unexpected-core-helper-restore'
    }.GetNewClosure()
    $coreHelperTransaction.VerifyScript = {
        param($context, $restoreResult, $actionResult)
        $coreHelperState.VerifyCalls++
        return [bool]$true
    }.GetNewClosure()
    $coreHelperBefore = Get-PreflightTestSnapshot -Paths $issue124Targets
    $coreHelperResult = $null
    $coreHelperCallError = $null
    try { $coreHelperResult = Invoke-PreflightTransactionInStageScope -Transaction $coreHelperTransaction -StagedNetworkLabRoot $networkLabStageRoot }
    catch { $coreHelperCallError = $_.Exception.GetBaseException() }
    $coreHelperAfter = Get-PreflightTestSnapshot -Paths $issue124Targets
    $coreHelperStatePreserved = $true
    foreach ($path in $issue124Targets) {
        if ($coreHelperBefore[$path].Sha256 -cne $coreHelperAfter[$path].Sha256 -or
            $coreHelperBefore[$path].Sddl -cne $coreHelperAfter[$path].Sddl) { $coreHelperStatePreserved = $false }
    }
    $coreHelperExceptionPreserved = [object]::ReferenceEquals($coreHelperState.ObservedException, $coreHelperState.ExpectedException)
    $coreHelperNoDependentOperation = $coreHelperState.RestoreCalls -eq 0 -and $coreHelperState.VerifyCalls -eq 0
    $coreHelperPass = (
        $coreHelperResult -and
        $coreHelperResult.status -ceq 'RESTORE_FAILED' -and
        $coreHelperResult.actionErrorType -ceq 'CvrNativeProcessException' -and
        $coreHelperResult.actionFailurePhase -ceq 'action' -and
        $coreHelperExceptionPreserved -and
        $coreHelperState.RuntimeJobCalls -eq 1 -and
        $coreHelperState.RuntimeJobRole -ceq 'helper-2.5.8-core' -and
        $coreHelperNoDependentOperation -and
        $coreHelperStatePreserved
    )
    Write-Host ('STCVRC_CASE issue=124 case=legacy-core-helper-stop-refusal result={0} actionType={1} helperRole={2} helperCalls={3} restoreCalls={4} verifyCalls={5} typePreserved={6} statePreserved={7} callError={8}' -f
        $(if ($coreHelperPass) { 'PASS' } else { 'FAIL' }),
        $(if ($coreHelperResult) { $coreHelperResult.actionErrorType } else { '<none>' }),
        $coreHelperState.RuntimeJobRole,$coreHelperState.RuntimeJobCalls,$coreHelperState.RestoreCalls,$coreHelperState.VerifyCalls,
        $coreHelperExceptionPreserved,$coreHelperStatePreserved,
        $(if ($coreHelperCallError) { $coreHelperCallError.GetType().Name } else { '<none>' })
    )

    Assert-PreflightTest ($installerRestorePass -and $coreHelperPass) 'Typed recovery installer or legacy core-helper stop refusal was lost or allowed dependent restore work.'

    # Issue 123: exercise staged installer and overlay wrappers with typed body and cleanup failures.
    $overlayGuiPath123 = Join-Path $programFilesDirectory 'clash-verge.exe'
    Write-PreflightTestFile -Path $overlayGuiPath123 -Bytes $pinBytes.gui258 -Protected
    function New-Issue123StagedTransaction {
        param(
            [System.Collections.IDictionary]$BaseTransaction,
            [System.Collections.IDictionary]$CallbackFunctionOverrides,
            [System.Collections.IDictionary]$State,
            [string]$Case,
            [string]$ExpectedCandidateGuiSha256,
            [string]$ExpectedCandidateServiceExeSha256
        )
        $transaction = @{}
        foreach ($transactionKey in $BaseTransaction.Keys) { $transaction[$transactionKey] = $BaseTransaction[$transactionKey] }
        $safeCallbackOverrides = @{}
        foreach ($functionName in $CallbackFunctionOverrides.Keys) {
            if ([string]$functionName -cne 'Invoke-CvrRuntimeJob') {
                $safeCallbackOverrides[[string]$functionName] = $CallbackFunctionOverrides[$functionName]
            }
        }
        $transaction.CallbackFunctionOverrides = $safeCallbackOverrides
        $transaction.CallbackState = $State
        $runtimeFunctionOverrides = @{
            'Start-CvrRuntimeJob' = {
                param([string]$Role,[string[]]$InstallerArguments = @(),[string]$CorePath,[string]$CoreSha256)
                $State.StartCalls++
                $State.StartRoles.Add([string]$Role)
                return [PSCustomObject]@{ Role=[string]$Role }
            }.GetNewClosure()
            'Complete-CvrRuntimeJob' = {
                param($Process)
                $State.CompleteCalls++
                $State.CompleteRoles.Add([string]$Process.Role)
                throw $State.ExpectedBodyException
            }.GetNewClosure()
            'Close-CvrRuntimeJob' = {
                param([AllowNull()]$Process)
                if ($Process) {
                    $role = [string]$Process.Role
                    $State.CloseCalls++
                    $State.CloseRoles.Add($role)
                    if ($State.CleanupFailures.ContainsKey($role)) { throw $State.CleanupFailures[$role] }
                }
            }.GetNewClosure()
            'Get-CvrNativeJobProcessSnapshot' = {
                param($NativeProcess)
                $State.SnapshotCalls++
                return [PSCustomObject]@{ RootExited=$false; RootExitUtc=[DateTime]::MinValue }
            }.GetNewClosure()
            'Get-InstalledCvrDirectory' = {
                param([string]$ExpectedVersion)
                $State.PostActionCalls++
                return [string]$State.InstallDirectory
            }.GetNewClosure()
            'Assert-NoService' = {
                $State.PostActionCalls++
                return [bool]$true
            }.GetNewClosure()
            'Assert-NoCvrProcesses' = {
                $State.PostActionCalls++
                return [bool]$true
            }.GetNewClosure()
        }
        $transaction.RuntimeFunctionOverrides = $runtimeFunctionOverrides
        $transaction.ActionScript = {
            param($context)
            $State.ActionCalls++
            $null = Initialize-CvrIdleTargetRuntime -Context $context -ExpectedCandidateGuiSha256 $ExpectedCandidateGuiSha256 -ExpectedCandidateServiceExeSha256 $ExpectedCandidateServiceExeSha256
            try {
                if ($Case -ceq 'installer') {
                    $null = Invoke-CvrInstallerAction -Version '2.5.8' -Arguments @('/S','/P','/UPDATE','/NS')
                } else {
                    $null = Invoke-CvrOverlayReinstallAction -InstallDirectory ([string]$context.Capture.installDirectory)
                }
            } catch {
                $State.ObservedException = $_.Exception.GetBaseException()
                throw
            }
            throw 'Synthetic staged runtime action unexpectedly returned.'
        }.GetNewClosure()
        $transaction.RestoreScript = {
            param($context,$actionResult)
            $State.RestoreCalls++
            [IO.File]::WriteAllText([string]$State.RestoreMarker,'unexpected dependent restore')
            return 'unexpected-restore'
        }.GetNewClosure()
        $transaction.VerifyScript = {
            param($context,$restoreResult,$actionResult)
            $State.VerifyCalls++
            [IO.File]::WriteAllText([string]$State.VerifyMarker,'unexpected dependent verify')
            return [bool]$true
        }.GetNewClosure()
        return $transaction
    }
    function Invoke-Issue123StagedCase {
        param(
            [System.Collections.IDictionary]$State,
            [string]$StageRoot,
            [string[]]$SnapshotPaths,
            [string]$ExpectedStartRoles,
            [string]$ExpectedCloseRoles,
            [int]$ExpectedSnapshotCalls
        )
        $transactionArguments = @{
            BaseTransaction = $issue124Transaction
            CallbackFunctionOverrides = $issue124RuntimeOverrides
            State = $State
            Case = [string]$State.Case
            ExpectedCandidateGuiSha256 = [string]$expectedPins.gui258
            ExpectedCandidateServiceExeSha256 = [string]$candidateServiceSha
        }
        $transaction = New-Issue123StagedTransaction @transactionArguments
        $before = Get-PreflightTestSnapshot -Paths $SnapshotPaths
        $result = $null
        $callError = $null
        try { $result = Invoke-PreflightTransactionInStageScope -Transaction $transaction -StagedNetworkLabRoot $StageRoot }
        catch { $callError = $_.Exception.GetBaseException() }
        $after = Get-PreflightTestSnapshot -Paths $SnapshotPaths
        $statePreserved = $true
        foreach ($path in $SnapshotPaths) {
            if ($before[$path].Sha256 -cne $after[$path].Sha256 -or $before[$path].Sddl -cne $after[$path].Sddl) {
                $statePreserved = $false
            }
        }
        $observedActionType = if ($result) { [string]$result.actionErrorType } else { '<none>' }
        $bodyExceptionPreserved = (
            $State.ObservedException -is [Stcvrc.CvrNativeProcessException] -and
            [object]::ReferenceEquals($State.ObservedException,$State.ExpectedBodyException)
        )
        $orderedStartRoles = [string]::Join(',',$State.StartRoles.ToArray())
        $orderedCloseRoles = [string]::Join(',',$State.CloseRoles.ToArray())
        $noDependentOperations = (
            $State.RestoreCalls -eq 0 -and $State.VerifyCalls -eq 0 -and
            $State.PostActionCalls -eq 0 -and
            -not (Test-Path -LiteralPath $State.RestoreMarker) -and
            -not (Test-Path -LiteralPath $State.VerifyMarker)
        )
        $State.Pass = (
            $result -and
            $observedActionType -ceq 'CvrNativeProcessException' -and
            $bodyExceptionPreserved -and
            $orderedStartRoles -ceq $ExpectedStartRoles -and
            $orderedCloseRoles -ceq $ExpectedCloseRoles -and
            $State.CompleteCalls -eq 1 -and
            $State.CloseCalls -eq $State.CloseRoles.Count -and
            $State.SnapshotCalls -eq $ExpectedSnapshotCalls -and
            $noDependentOperations -and
            $statePreserved
        )
        Write-Host ('STCVRC_CASE issue=123 case={0} result={1} actionType={2} bodyPreserved={3} startCalls={4} completeCalls={5} closeCalls={6} closeRoles={7} restoreCalls={8} verifyCalls={9} noDependentOperations={10} statePreserved={11} callError={12}' -f
            $State.Case,
            $(if ($State.Pass) { 'PASS' } else { 'RED' }),
            $observedActionType,$bodyExceptionPreserved,$State.StartCalls,$State.CompleteCalls,$State.CloseCalls,
            $(if ($orderedCloseRoles) { $orderedCloseRoles } else { '<none>' }),
            $State.RestoreCalls,$State.VerifyCalls,$noDependentOperations,$statePreserved,
            $(if ($callError) { $callError.GetType().Name } else { '<none>' })
        )
        return [bool]$State.Pass
    }
    $issue123Targets = @($issue124Targets) + @($overlayGuiPath123)
    $issue123InstallerState = @{
        Case='installer'
        ActionCalls=0; StartCalls=0; CompleteCalls=0; CloseCalls=0; SnapshotCalls=0
        PostActionCalls=0; RestoreCalls=0; VerifyCalls=0; ObservedException=$null; Pass=$false
        StartRoles=[Collections.Generic.List[string]]::new()
        CompleteRoles=[Collections.Generic.List[string]]::new()
        CloseRoles=[Collections.Generic.List[string]]::new()
        ExpectedBodyException=$null
        CleanupFailures=@{}
        RestoreMarker=(Join-Path $fixtureRoot 'unexpected-issue123-installer-restore')
        VerifyMarker=(Join-Path $fixtureRoot 'unexpected-issue123-installer-verify')
    }
    $issue123InstallerState.InstallDirectory = [IO.Path]::GetFullPath($programFilesDirectory)
    $issue123InstallerState.ExpectedBodyException = New-CvrNativeProcessException -Role 'installer-2.5.8' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    $issue123InstallerState.CleanupFailures['installer-2.5.8'] = [IO.IOException]::new('synthetic installer cleanup failure')
    $issue123OverlayInstallerTypedState = @{
        Case='overlay-installer-typed-cleanup'
        ActionCalls=0; StartCalls=0; CompleteCalls=0; CloseCalls=0; SnapshotCalls=0
        PostActionCalls=0; RestoreCalls=0; VerifyCalls=0; ObservedException=$null; Pass=$false
        StartRoles=[Collections.Generic.List[string]]::new()
        CompleteRoles=[Collections.Generic.List[string]]::new()
        CloseRoles=[Collections.Generic.List[string]]::new()
        ExpectedBodyException=$null
        CleanupFailures=@{}
        RestoreMarker=(Join-Path $fixtureRoot 'unexpected-issue123-overlay-installer-restore')
        VerifyMarker=(Join-Path $fixtureRoot 'unexpected-issue123-overlay-installer-verify')
    }
    $issue123OverlayInstallerTypedState.InstallDirectory = [IO.Path]::GetFullPath($programFilesDirectory)
    $issue123OverlayInstallerTypedState.ExpectedBodyException = New-CvrNativeProcessException -Role 'installer-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    $issue123OverlayInstallerTypedState.CleanupFailures['installer-2.5.10'] = New-CvrNativeProcessException -Role 'installer-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    $issue123OverlayInstallerTypedState.CleanupFailures['overlay-gui-2.5.10'] = [IO.IOException]::new('synthetic overlay GUI cleanup failure')
    $issue123OverlayGuiTypedState = @{
        Case='overlay-gui-typed-cleanup'
        ActionCalls=0; StartCalls=0; CompleteCalls=0; CloseCalls=0; SnapshotCalls=0
        PostActionCalls=0; RestoreCalls=0; VerifyCalls=0; ObservedException=$null; Pass=$false
        StartRoles=[Collections.Generic.List[string]]::new()
        CompleteRoles=[Collections.Generic.List[string]]::new()
        CloseRoles=[Collections.Generic.List[string]]::new()
        ExpectedBodyException=$null
        CleanupFailures=@{}
        RestoreMarker=(Join-Path $fixtureRoot 'unexpected-issue123-overlay-gui-restore')
        VerifyMarker=(Join-Path $fixtureRoot 'unexpected-issue123-overlay-gui-verify')
    }
    $issue123OverlayGuiTypedState.InstallDirectory = [IO.Path]::GetFullPath($programFilesDirectory)
    $issue123OverlayGuiTypedState.ExpectedBodyException = New-CvrNativeProcessException -Role 'installer-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    $issue123OverlayGuiTypedState.CleanupFailures['installer-2.5.10'] = [IO.IOException]::new('synthetic overlay installer cleanup failure')
    $issue123OverlayGuiTypedState.CleanupFailures['overlay-gui-2.5.10'] = New-CvrNativeProcessException -Role 'gui-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    $issue123InstallerPass = Invoke-Issue123StagedCase -State $issue123InstallerState -StageRoot $networkLabStageRoot -SnapshotPaths $issue123Targets -ExpectedStartRoles 'installer-2.5.8' -ExpectedCloseRoles 'installer-2.5.8' -ExpectedSnapshotCalls 0
    $issue123OverlayInstallerTypedPass = Invoke-Issue123StagedCase -State $issue123OverlayInstallerTypedState -StageRoot $networkLabStageRoot -SnapshotPaths $issue123Targets -ExpectedStartRoles 'overlay-gui-2.5.10,installer-2.5.10' -ExpectedCloseRoles 'installer-2.5.10,overlay-gui-2.5.10' -ExpectedSnapshotCalls 1
    $issue123OverlayGuiTypedPass = Invoke-Issue123StagedCase -State $issue123OverlayGuiTypedState -StageRoot $networkLabStageRoot -SnapshotPaths $issue123Targets -ExpectedStartRoles 'overlay-gui-2.5.10,installer-2.5.10' -ExpectedCloseRoles 'installer-2.5.10,overlay-gui-2.5.10' -ExpectedSnapshotCalls 1
    $issue123StagedPass = ($issue123InstallerPass -and $issue123OverlayInstallerTypedPass -and $issue123OverlayGuiTypedPass)
    # Issue 124: execute the production recovery catch bodies with typed and ordinary failures.
    $recoveryOperatorPath124 = Join-Path $PSScriptRoot 'windows_idle_preflight_target_operator.ps1'
    $recoveryOperatorTokens124 = $null
    $recoveryOperatorParseErrors124 = $null
    $recoveryOperatorAst124 = [System.Management.Automation.Language.Parser]::ParseFile($recoveryOperatorPath124,[ref]$recoveryOperatorTokens124,[ref]$recoveryOperatorParseErrors124)
    if ($recoveryOperatorParseErrors124.Count -ne 0) { throw 'Recovery operator source did not parse for the typed catch fixture.' }
    $recoveryAcceptanceAst124 = $recoveryOperatorAst124.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'Invoke-CvrIdlePreflightTargetAcceptance'
    },$true)
    if (-not $recoveryAcceptanceAst124) { throw 'Packaged recovery acceptance function was not found.' }
    $coreRestoreTries124 = [Collections.Generic.List[object]]::new()
    $serviceRestoreTries124 = [Collections.Generic.List[object]]::new()
    $recoveryTryNodes124 = @(
        $recoveryAcceptanceAst124.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.TryStatementAst] -and
            $node.CatchClauses.Count -eq 1
        },$true)
    )
    foreach ($tryNode124 in $recoveryTryNodes124) {
        $coreCallFound124 = $false
        $serviceCallFound124 = $false
        foreach ($statement124 in @($tryNode124.Body.Statements)) {
            if ($statement124 -is [System.Management.Automation.Language.TryStatementAst] -or
                $statement124 -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
            if (-not $coreCallFound124 -and $statement124.Find({
                param($statementNode)
                $statementNode -is [System.Management.Automation.Language.CommandAst] -and
                $statementNode.GetCommandName() -ceq 'Restore-CvrCorePairPreimage'
            },$false)) { $coreCallFound124 = $true }
            if (-not $serviceCallFound124 -and $statement124.Find({
                param($statementNode)
                $statementNode -is [System.Management.Automation.Language.CommandAst] -and
                $statementNode.GetCommandName() -ceq 'Install-CvrIdleService'
            },$false)) { $serviceCallFound124 = $true }
        }
        if ($coreCallFound124) { $coreRestoreTries124.Add($tryNode124) }
        if ($serviceCallFound124) { $serviceRestoreTries124.Add($tryNode124) }
    }
    Assert-PreflightTest (
        $coreRestoreTries124.Count -eq 2 -and
        $serviceRestoreTries124.Count -eq 1 -and
        $coreRestoreTries124[0].CatchClauses.Count -eq 1 -and
        $coreRestoreTries124[1].CatchClauses.Count -eq 1 -and
        $serviceRestoreTries124[0].CatchClauses.Count -eq 1
    ) 'Expected exactly two packaged core-preimage catches and one idle-service catch at their direct command boundaries.'
    $recoveryCatchProbeModule = New-Module -Name 'CvrIssue124RecoveryCatchProbe' -ArgumentList @($PSScriptRoot,$recoveryOperatorPath124) -ScriptBlock {
        param([string]$TestSourceRoot,[string]$OperatorPath)
        . (Join-Path $TestSourceRoot 'windows_native_waits.ps1')
        . $OperatorPath
        $script:issue124RecoveryProbe = $null
        function Restore-CvrCorePairPreimage {
            param([object]$Preimage,[string]$HelperVersion)
            $script:issue124RecoveryProbe.CommandCalls++
            throw $script:issue124RecoveryProbe.ExpectedException
        }
        function Install-CvrIdleService {
            param([string]$Version,[string]$InstallDirectory,[object]$ProgramFilesEntry,[object]$CoreEntry,[bool]$CoreShouldBeRunning)
            $script:issue124RecoveryProbe.CommandCalls++
            throw $script:issue124RecoveryProbe.ExpectedException
        }
        function InvokeCvrIssue124RecoveryCatchProbe {
            param([string]$TryBody,[string]$CatchBody,[object]$ExpectedException)
            $restoreErrors = [Collections.Generic.List[string]]::new()
            $script:issue124RecoveryProbe = [PSCustomObject]@{
                ExpectedException = $ExpectedException
                ObservedException = $null
                CommandCalls = 0
                NextOperationCalls = 0
            }
            $capture = [PSCustomObject]@{
                corePair = [PSCustomObject]@{
                    programFiles = [PSCustomObject]@{ path='synthetic-program-files' }
                    service = [PSCustomObject]@{ path='synthetic-service-core' }
                }
            }
            $installDirectory = [IO.Path]::GetTempPath()
            $restoreProgressState = [PSCustomObject]@{ RestoreStep=$null }
            $probeSource = 'try ' + $TryBody + ' catch ' + $CatchBody +
                [Environment]::NewLine + '$script:issue124RecoveryProbe.NextOperationCalls++'
            $probeScript = [System.Management.Automation.ScriptBlock]::Create($probeSource)
            try { $null = & $probeScript } catch {
                $script:issue124RecoveryProbe.ObservedException = $_.Exception.GetBaseException()
            }
            return [PSCustomObject]@{
                ObservedException = $script:issue124RecoveryProbe.ObservedException
                CommandCalls = [int]$script:issue124RecoveryProbe.CommandCalls
                NextOperationCalls = [int]$script:issue124RecoveryProbe.NextOperationCalls
                RestoreErrorCount = [int]$restoreErrors.Count
            }
        }
        Export-ModuleMember -Function InvokeCvrIssue124RecoveryCatchProbe
    }
    try {
        $recoveryCatchProbeApi = Import-Module -ModuleInfo $recoveryCatchProbeModule -AsCustomObject -Force -ErrorAction Stop
        $expectedRecoveryStop124 = New-CvrNativeProcessException -Role 'helper-2.5.8' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
        $recoveryTryBodies124 = @(
            $coreRestoreTries124[0].Body.Extent.Text
            $coreRestoreTries124[1].Body.Extent.Text
            $serviceRestoreTries124[0].Body.Extent.Text
        )
        $recoveryCatchBodies124 = @(
            $coreRestoreTries124[0].CatchClauses[0].Body.Extent.Text
            $coreRestoreTries124[1].CatchClauses[0].Body.Extent.Text
            $serviceRestoreTries124[0].CatchClauses[0].Body.Extent.Text
        )
        $recoveryCatchNames124 = @('restore-preimage-core-pair','restore-final-core-pair','restore-idle-service')
        $recoveryCatchPass124 = $true
        for ($catchIndex124 = 0; $catchIndex124 -lt $recoveryCatchBodies124.Count; $catchIndex124++) {
            $catchResult124 = $recoveryCatchProbeApi.InvokeCvrIssue124RecoveryCatchProbe($recoveryTryBodies124[$catchIndex124],$recoveryCatchBodies124[$catchIndex124],$expectedRecoveryStop124)
            $sameTypedStop124 = (
                $catchResult124.ObservedException -is [Stcvrc.CvrNativeProcessException] -and
                [object]::ReferenceEquals($catchResult124.ObservedException,$expectedRecoveryStop124)
            )
            $catchPass124 = $sameTypedStop124 -and $catchResult124.CommandCalls -eq 1 -and $catchResult124.NextOperationCalls -eq 0
            $recoveryCatchPass124 = $recoveryCatchPass124 -and $catchPass124
            Write-Host ('STCVRC_CASE issue=124 case={0} result={1} sameTypedException={2} commandCalls={3} nextOperations={4} restoreErrors={5}' -f
                $recoveryCatchNames124[$catchIndex124],$(if($catchPass124){'PASS'}else{'RED'}),$sameTypedStop124,$catchResult124.CommandCalls,$catchResult124.NextOperationCalls,$catchResult124.RestoreErrorCount)
        }
        $ordinaryRecoveryProbe124 = $recoveryCatchProbeApi.InvokeCvrIssue124RecoveryCatchProbe(
            $recoveryTryBodies124[0],
            $recoveryCatchBodies124[0],
            [IO.IOException]::new('synthetic ordinary recovery failure')
        )
        $ordinaryRecoveryPass124 = (
            $null -eq $ordinaryRecoveryProbe124.ObservedException -and
            $ordinaryRecoveryProbe124.CommandCalls -eq 1 -and
            $ordinaryRecoveryProbe124.NextOperationCalls -eq 1 -and
            $ordinaryRecoveryProbe124.RestoreErrorCount -eq 1
        )
        Write-Host ('STCVRC_CASE issue=124 case=ordinary-recovery-catch result={0} commandCalls={1} nextOperations={2} restoreErrors={3}' -f
            $(if($ordinaryRecoveryPass124){'PASS'}else{'RED'}),$ordinaryRecoveryProbe124.CommandCalls,$ordinaryRecoveryProbe124.NextOperationCalls,$ordinaryRecoveryProbe124.RestoreErrorCount)
    } finally {
        Remove-Module -Name 'CvrIssue124RecoveryCatchProbe' -Force -ErrorAction SilentlyContinue
    }
    $issue124RecoveryCatchPass = $recoveryCatchPass124 -and $ordinaryRecoveryPass124
    Assert-PreflightTest ($issue123StagedPass -and $issue124RecoveryCatchPass) 'Staged cleanup or packaged recovery catches lost the first typed unconfirmed-stop failure or continued into a dependent operation.'
    Remove-CvrSyntheticLegacyPreimage -Fixture $legacyFixture
    $legacyFixture = $null
    $script:legacyStateFixture = $null


    Remove-Item -LiteralPath $overlayGuiPath123 -Force -ErrorAction Stop

    # Issue 124: exercise the staged transaction helpers with a typed, unconfirmed stop.
    $stagedTransactionFiles124 = @(
        'windows_native_waits.ps1',
        'windows_core_preimage_paths.ps1',
        'windows_idle_baseline_guard.ps1',
        'windows_idle_transaction.ps1',
        'windows_legacy_state_transaction.ps1',
        'windows_idle_target_runtime.ps1'
    )
    foreach ($name in $stagedTransactionFiles124) {
        $stagedPath = Join-Path $networkLabStageRoot $name
        if (-not (Test-Path -LiteralPath $stagedPath -PathType Leaf)) {
            throw 'Staged typed-stop transaction input is missing.'
        }
    }
    . (Join-Path $networkLabStageRoot 'windows_native_waits.ps1')
    . (Join-Path $networkLabStageRoot 'windows_core_preimage_paths.ps1')
    . (Join-Path $networkLabStageRoot 'windows_idle_baseline_guard.ps1')
    . (Join-Path $networkLabStageRoot 'windows_idle_transaction.ps1')
    . (Join-Path $networkLabStageRoot 'windows_legacy_state_transaction.ps1')
    . (Join-Path $networkLabStageRoot 'windows_idle_target_runtime.ps1')

    $stageBinding124 = $null
    try {
        $stageBinding124 = Get-CvrIdlePackageStageBinding -StageRoot $stageRoot -ExpectedStageRoot $stageRoot -ExpectedPackageManifestSha256 $manifestSha256
        Assert-PreflightTest (
            [IO.Path]::GetFullPath([string]$stageBinding124.StageRoot) -ceq $stageRoot -and
            [string]$stageBinding124.SourceManifestSha256 -ceq $manifestSha256
        ) 'Staged transaction inputs did not match the synthetic manifest pin.'
    } finally {
        if ($stageBinding124) {
            foreach ($handle in @($stageBinding124.OpenFiles)) {
                if ($handle) { $handle.Dispose() }
            }
        }
    }

    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_REPOSITORY -ne 'smart-tinker/stcvrc') {
        throw 'Typed-stop legacy fixture is restricted to the disposable public GitHub Actions runner.'
    }
    $legacyIdentity124 = [Security.Principal.WindowsIdentity]::GetCurrent()
    $legacyPrincipal124 = [Security.Principal.WindowsPrincipal]::new($legacyIdentity124)
    try {
        if (-not $legacyPrincipal124.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Typed-stop legacy fixture requires the disposable runner.'
        }
    } finally {
        $legacyIdentity124.Dispose()
    }

    $legacyWindowStateRoot124 = Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev'
    $legacyWindowStateDirectoryExisted124 = Test-Path -LiteralPath $legacyWindowStateRoot124 -PathType Container
    $legacyBaseline124 = Get-CvrLegacyState
    if (@($legacyBaseline124.files | Where-Object { $_.present }).Count -or
        @($legacyBaseline124.registry | Where-Object { $_.present }).Count) {
        throw 'Refusing preexisting synthetic legacy state.'
    }
    $runKeyPath124 = 'Software\Microsoft\Windows\CurrentVersion\Run'
    foreach ($hiveName in @('CurrentUser','LocalMachine')) {
        $hive124 = [System.Enum]::Parse([Microsoft.Win32.RegistryHive], $hiveName)
        $baseKey124 = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive124, [Microsoft.Win32.RegistryView]::Registry64)
        try {
            $runKey124 = $baseKey124.OpenSubKey($runKeyPath124, $false)
            if (-not $runKey124) { throw 'Refusing to create a missing synthetic Run key.' }
            $runKey124.Dispose()
        } finally { $baseKey124.Dispose() }
    }

    $legacyFixture124 = $null
    $legacyCleanupAllowed124 = $true
    $legacyStopPass124 = $false
    try {
        $legacyFixture124 = New-CvrSyntheticLegacyPreimage
        $script:legacyStateFixture = $legacyFixture124
        $script:targetTransactionCapture124 = [PSCustomObject]@{
            targetIdentity = [string]$targetIdentity
            capturedAtUtc = [DateTime]::UtcNow
            coreShouldBeRunning = [bool]$false
            idleObservation = [ordered]@{}
            pinnedFiles = $pinnedFiles
            corePair = $capture.corePair
        }
        foreach ($property in @($operatorCaptureReceipt.idleObservation.PSObject.Properties)) {
            $script:targetTransactionCapture124.idleObservation[[string]$property.Name] = $property.Value
        }
        $script:legacyPostAction124 = $null
        $script:expectedStopException124 = $null
        $script:innerStopException124 = $null
        $script:restoreCalls124 = 0
        $script:verifyCalls124 = 0
        $transactionArguments124 = @{
            CaptureScript = { $script:targetTransactionCapture124 }
            ExpectedTargetIdentity = $targetIdentity
            ExpectedPins = $expectedPins
            ActionScript = {
                param($capturedBaseline)
                try {
                    Invoke-CvrStateTransaction -Phase 'synthetic unconfirmed stop' -HelperVersion '2.5.8' -InstallDirectory (Join-Path $env:ProgramFiles 'Clash Verge') -Action {
                        foreach ($fileIndex124 in 0..($script:legacyFixture124.state.files.Count - 1)) {
                            $fileEntry124 = $script:legacyFixture124.state.files[$fileIndex124]
                            $changedBytes124 = [Text.UTF8Encoding]::new($false).GetBytes(
                                'STCVRC synthetic unconfirmed stop ' + [string]$script:legacyFixture124.fixtureId + ' file ' + [string]$fileIndex124
                            )
                            [IO.File]::WriteAllBytes([string]$fileEntry124.path, $changedBytes124)
                            if ($fileIndex124 -eq 0) {
                                $acl124 = Get-Acl -LiteralPath ([string]$fileEntry124.path) -ErrorAction Stop
                                $sid124 = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-111111111-222222222-333333333-12401')
                                $rule124 = [Security.AccessControl.FileSystemAccessRule]::new(
                                    $sid124,
                                    [Security.AccessControl.FileSystemRights]::ReadAttributes,
                                    [Security.AccessControl.AccessControlType]::Allow
                                )
                                $null = $acl124.AddAccessRule($rule124)
                                Set-Acl -LiteralPath ([string]$fileEntry124.path) -AclObject $acl124 -ErrorAction Stop
                            }
                        }
                        for ($runIndex124 = 0; $runIndex124 -lt $script:legacyFixture124.state.registry.Count; $runIndex124++) {
                            $runEntry124 = $script:legacyFixture124.state.registry[$runIndex124]
                            Set-CvrLegacyRunValue -Hive ([string]$runEntry124.hive) -Name ([string]$runEntry124.name) -Kind ([string]$runEntry124.kind) -Data (
                                'STCVRC-fixture-' + [string]$script:legacyFixture124.fixtureId + '-blocked-' + [string]$runIndex124
                            )
                        }
                        $script:legacyPostAction124 = Get-CvrLegacyState
                        $script:expectedStopException124 = New-CvrNativeProcessException -Role 'fixture-helper' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $true
                        throw $script:expectedStopException124
                    }
                } catch {
                    $script:innerStopException124 = $_.Exception
                    throw
                }
            }
            RestoreScript = {
                param($capturedBaseline)
                $script:restoreCalls124++
                return 'unexpected restore'
            }
            VerifyScript = {
                param($capturedBaseline, $restoreResult)
                $script:verifyCalls124++
                return [bool]$true
            }
        }
        $transactionResult124 = Invoke-CvrIdleTargetTransaction @transactionArguments124

        $byteChanges124 = 0
        $aclChanges124 = 0
        for ($fileIndex124 = 0; $fileIndex124 -lt $legacyFixture124.state.files.Count; $fileIndex124++) {
            $beforeFile124 = $legacyFixture124.state.files[$fileIndex124]
            $afterFile124 = $script:legacyPostAction124.files[$fileIndex124]
            if ($beforeFile124.bytes -cne $afterFile124.bytes) { $byteChanges124++ }
            if ($beforeFile124.sddl -cne $afterFile124.sddl) { $aclChanges124++ }
        }
        $runChanges124 = 0
        for ($runIndex124 = 0; $runIndex124 -lt $legacyFixture124.state.registry.Count; $runIndex124++) {
            $beforeRun124 = $legacyFixture124.state.registry[$runIndex124]
            $afterRun124 = $script:legacyPostAction124.registry[$runIndex124]
            if ($beforeRun124.kind -ceq $afterRun124.kind -and
                -not (Test-CvrRegistryDataEqual -Expected $beforeRun124.data -Actual $afterRun124.data)) {
                $runChanges124++
            }
        }
        $actionChanged124 = ($byteChanges124 -eq 2 -and $aclChanges124 -eq 1 -and $runChanges124 -eq 4)
        $postActionRetained124 = $false
        try {
            Assert-CvrLegacyState -Expected $script:legacyPostAction124 -Phase 'unconfirmed stop post-action retention'
            $postActionRetained124 = $true
        } catch { }
        $typedStopPreserved124 = (
            $script:innerStopException124 -is [Stcvrc.CvrNativeProcessException] -and
            [object]::ReferenceEquals($script:innerStopException124, $script:expectedStopException124) -and
            [string]$script:innerStopException124.Role -ceq 'fixture-helper' -and
            [string]$script:innerStopException124.Reason -ceq 'tree-stop-unconfirmed' -and
            -not [bool]$script:innerStopException124.TreeStopped
        )
        $outerStopSuppressed124 = (
            $transactionResult124.ActionFailure -ceq [string]$script:expectedStopException124.Message -and
            $transactionResult124.RestoreFailure -ceq 'Restore suppressed because native process-tree closure is unconfirmed.' -and
            $script:restoreCalls124 -eq 0 -and
            $script:verifyCalls124 -eq 0
        )
        $legacyStopPass124 = ($actionChanged124 -and $postActionRetained124 -and $typedStopPreserved124 -and $outerStopSuppressed124)
        Write-Host ("STCVRC_CASE issue=124 case=staged-unconfirmed-stop result={0} typedPreserved={1} actionBytesChanged={2} actionAclChanged={3} actionRunValuesChanged={4} postActionRetained={5} restoreCalls={6} verifyCalls={7}" -f $(if($legacyStopPass124){'PASS'}else{'FAIL'}),$typedStopPreserved124,$byteChanges124,$aclChanges124,$runChanges124,$postActionRetained124,$script:restoreCalls124,$script:verifyCalls124)
        if (-not $legacyStopPass124) { throw 'Staged transaction did not preserve the typed unconfirmed-stop no-write gate.' }
    } finally {
        $script:legacyStateFixture = $null
        if ($legacyCleanupAllowed124) {
            try {
                Restore-CvrLegacyState -State $legacyBaseline124
                Assert-CvrLegacyState -Expected $legacyBaseline124 -Phase 'typed-stop fixture cleanup'
                if (-not $legacyWindowStateDirectoryExisted124 -and
                    (Test-Path -LiteralPath $legacyWindowStateRoot124 -PathType Container)) {
                    $leftoverLegacyFiles124 = @(Get-ChildItem -LiteralPath $legacyWindowStateRoot124 -Force -ErrorAction Stop)
                    if ($leftoverLegacyFiles124.Count -ne 0) { throw 'Synthetic legacy state cleanup left unrecognized content.' }
                    Remove-Item -LiteralPath $legacyWindowStateRoot124 -Force -ErrorAction Stop
                }
            } catch {
                $cleanupType124 = $_.Exception.GetBaseException().GetType().Name
                if ($cleanupType124 -notmatch '^[A-Za-z][A-Za-z0-9_.]{0,63}$') { $cleanupType124 = 'OtherException' }
                Write-Host ("STCVRC_CASE issue=124 case=staged-unconfirmed-stop cleanup=FAIL type={0}" -f $cleanupType124)
                throw 'Synthetic legacy state cleanup failed.'
            }
        }
    }
    if (-not $legacyStopPass124) { throw 'Staged typed-stop transaction behavior was not verified.' }

    if ($issue136Failures.Count -gt 0) {
        throw ('Issue 136 persisted service intent checks failed: ' + [string]::Join(',',$issue136Failures.ToArray()))
    }

} finally {
    try {
        if (-not $script:preflightChildTreeStopUnconfirmed -and $runtimeProbeProcesses.Count -gt 0) {
            Stop-PreflightRuntimeProbeProcesses -Processes $runtimeProbeProcesses -StopPaths $runtimeProbeStopPaths
        }
    } finally {
        try {
            if ($script:preflightChildTreeStopUnconfirmed -or $runtimeProbeProcesses.Count -gt 0) {
                $preserveReason = if ($script:preflightChildTreeStopUnconfirmed) { 'tree-stop-unconfirmed' } else { 'runtime-probe-stop-unconfirmed' }
                Write-Host ('STCVRC_PREFLIGHT_CHILD_CLEANUP fixture_state=preserved reason={0}' -f $preserveReason)
            } else {
                if ($legacyFixture) { Remove-CvrSyntheticLegacyPreimage -Fixture $legacyFixture }
                if (Test-Path -LiteralPath $fixtureRoot -PathType Container) {
                    Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction Stop
                }
            }
        } finally {
            $env:APPDATA = $originalAppData
            $env:ProgramData = $originalProgramData
            $env:ProgramFiles = $originalProgramFiles
        }
    }
}
Write-Output 'Windows public Capture/Plan/Preflight, persisted idle service intent, strict staged runtime body deadline, typed-stop transaction, and issue 124 wrapper checks passed with synthetic inputs.'
