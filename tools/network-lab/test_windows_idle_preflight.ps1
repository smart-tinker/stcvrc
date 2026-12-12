$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows_core_preimage_paths.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_baseline_guard.ps1')
. (Join-Path $PSScriptRoot 'windows_legacy_state_transaction.ps1')
. (Join-Path $PSScriptRoot 'windows_native_waits.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_transaction.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_capture_operator.ps1')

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
    [ValidateSet('Capture', 'Plan')][string]$WriterMode,
    [object]$Request
) {
    if (($WriterMode -and $null -eq $Request) -or (-not $WriterMode -and $null -ne $Request)) {
        throw 'Writer mode and JSON request must be supplied together.'
    }
    $requestBytes = $null
    if ($null -ne $Request) {
        $requestJson = ConvertTo-Json -InputObject $Request -Depth 16 -Compress -ErrorAction Stop
        $requestBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($requestJson)
        if ($requestBytes.Length -gt 1048576) { throw 'Synthetic writer request exceeded the input limit.' }
    }

    $powershell51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $parts = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned',
        '-File', (Quote-PreflightTestArgument $ScriptPath)
    )
    if ($null -ne $ScriptArguments) {
        foreach ($argument in $ScriptArguments) {
            $parts += Quote-PreflightTestArgument ([string]$argument)
        }
    } elseif ($WriterMode) {
        $parts += @('-Mode', (Quote-PreflightTestArgument $WriterMode))
    } else {
        $parts += @(
            '-PlanPath', (Quote-PreflightTestArgument $PlanPath),
            '-ExpectedPlanSha256', (Quote-PreflightTestArgument $PlanSha256),
            '-ExpectedStageRoot', (Quote-PreflightTestArgument $StageRoot),
            '-ExpectedPackageManifestSha256', (Quote-PreflightTestArgument $ManifestSha256),
            '-TimeoutSeconds', [string]$TimeoutSeconds
        )
        if ($SyntheticDelaySeconds -gt 0) {
            $parts += @('-SyntheticTestDelaySeconds', [string]$SyntheticDelaySeconds)
        }
    }

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $powershell51
    $startInfo.Arguments = $parts -join ' '
    $startInfo.WorkingDirectory = [IO.Path]::GetTempPath()
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = ($null -ne $requestBytes)
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [Text.UTF8Encoding]::new($false, $true)
    $startInfo.StandardErrorEncoding = [Text.UTF8Encoding]::new($false, $true)
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $started = $false
    $stdinTask = $null
    $stdoutTask = $null
    $stderrTask = $null
    try {
        if (-not $process.Start()) { throw 'Preflight command did not start.' }
        $started = $true
        $deadline = [DateTime]::UtcNow.AddSeconds(45)
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if ($null -ne $requestBytes) {
            $stdinTask = $process.StandardInput.BaseStream.WriteAsync($requestBytes, 0, $requestBytes.Length)
            $remaining = [int][Math]::Max(1, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
            if (-not $stdinTask.Wait($remaining)) { throw 'Preflight request write exceeded the bounded test deadline.' }
            $stdinTask.GetAwaiter().GetResult()
            $process.StandardInput.Close()
        }
        $remaining = [int][Math]::Max(1, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if (-not $process.WaitForExit($remaining)) {
            throw 'Preflight command exceeded the bounded test deadline.'
        }
        $remaining = [int][Math]::Max(1, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if (-not $stdoutTask.Wait($remaining) -or -not $stderrTask.Wait($remaining)) {
            throw 'Preflight output exceeded the bounded test deadline.'
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($stdout.Length -gt 4096 -or $stderr.Length -gt 4096) {
            throw 'Preflight diagnostics exceeded the test output limit.'
        }
        $document = $null
        if ($stdout -match '^\s*\{') {
            try { $document = ConvertFrom-Json -InputObject $stdout -ErrorAction Stop } catch {}
        }
        return [PSCustomObject]@{ ExitCode = [int]$process.ExitCode; StdOut = $stdout; StdErr = $stderr; Document = $document }
    } finally {
        if ($started) {
            if (-not $process.HasExited) {
                try { $process.Kill(); $null = $process.WaitForExit(5000) } catch {}
            }
            if (-not $process.HasExited) { throw 'Preflight command stop could not be proven.' }
            foreach ($task in @($stdinTask, $stdoutTask, $stderrTask)) {
                if ($task -and -not $task.IsCompleted) {
                    try { $null = $task.Wait(5000) } catch {}
                }
            }
        }
        $process.Dispose()
    }
}

function Invoke-CaptureOperatorTestCommand(
    [string]$BootstrapPath,
    [string]$OperatorPath,
    [string]$StageRoot,
    [string]$ManifestSha256,
    [string]$RequestPath,
    [string]$ScenarioPath,
    [int]$TimeoutSeconds = 30
) {
    $arguments = @(
        '-OperatorPath', $OperatorPath,
        '-StageRoot', $StageRoot,
        '-ExpectedPackageManifestSha256', $ManifestSha256,
        '-RequestPath', $RequestPath,
        '-ScenarioPath', $ScenarioPath,
        '-TimeoutSeconds', [string]$TimeoutSeconds
    )
    return Invoke-PreflightTestCommand -ScriptPath $BootstrapPath -ScriptArguments $arguments -TimeoutSeconds 30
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
$targetIdentity = 'stcvrc-ci-synthetic-preflight'
$originalAppData = $env:APPDATA
$originalProgramData = $env:ProgramData
$originalProgramFiles = $env:ProgramFiles
$legacyFixture = $null
try {
    New-PreflightTestDirectory $fixtureRoot
    $env:APPDATA = Join-Path $fixtureRoot 'appdata'
    New-PreflightTestDirectory $env:APPDATA
    $env:ProgramData = Join-Path $fixtureRoot 'program-data'
    $serviceExeDirectory = Join-Path (Join-Path $env:ProgramData 'clash-verge-service') 'bin'
    New-PreflightTestDirectory $env:ProgramData
    New-PreflightTestDirectory (Join-Path $env:ProgramData 'clash-verge-service')
    New-PreflightTestDirectory $serviceExeDirectory
    $legacyFixture = New-CvrSyntheticLegacyPreimage
    New-PreflightTestDirectory $packageRoot
    New-PreflightTestDirectory $toolsStageRoot
    New-PreflightTestDirectory $networkLabStageRoot
    New-PreflightTestDirectory $localRoot
    New-PreflightTestDirectory $stageFilesRoot
    New-PreflightTestDirectory $payloadRoot
    New-PreflightTestDirectory (Join-Path $payloadRoot 'cvr-2.5.10')
    New-PreflightTestDirectory (Join-Path $payloadRoot 'cvr-2.5.8')

    $pinBytes = [ordered]@{
        gui258 = [byte[]]@(2, 5, 8, 1)
        serviceExe258 = [byte[]]@(2, 5, 8, 2)
        candidateCore = [byte[]]@(1, 19, 33, 11)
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

    $operatorStageFiles = @(
        'windows_idle_capture_operator.ps1',
        'windows_core_preimage_paths.ps1',
        'windows_idle_baseline_guard.ps1',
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

    $programFilesDirectory = Join-Path $fixtureRoot 'program-files'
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
    [IO.File]::WriteAllBytes($programFilesPath, [byte[]]@(2, 5, 8, 4))
    [IO.File]::WriteAllBytes($serviceCorePath, [byte[]]@(2, 5, 8, 5))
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
        observer = [ordered]@{
            ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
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
            ExpectedOwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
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

& $OperatorPath -StageRoot $StageRoot -ExpectedPackageManifestSha256 $ExpectedPackageManifestSha256 -RequestPath $RequestPath -TimeoutSeconds $TimeoutSeconds
$operatorExitCode = $LASTEXITCODE
if ($null -eq $operatorExitCode) { throw 'Operator exit code was unavailable.' }
exit ([int]$operatorExitCode)
'@
    Write-PreflightTestFile -Path $bootstrapPath -Bytes ([Text.UTF8Encoding]::new($false, $true).GetBytes($bootstrapSource)) -Protected
    $operatorTrackedPaths = @(
        $manifestPath, $programFilesPath, $serviceCorePath,
        $programFilesBackup.backup, $serviceBackup.backup,
        $capture.rollbackState.gui.backup, $capture.rollbackState.serviceExe.backup, $seedPath
    ) + @($pinPaths.Values) + @($stagePinPaths.Values) + @($operatorStageFiles | ForEach-Object { Join-Path $networkLabStageRoot $_ })
    $operatorInputSnapshot = Get-PreflightTestSnapshot -Paths $operatorTrackedPaths

    function New-CaptureOperatorScenario(
        [switch]$UnknownServiceOwner,
        [switch]$UnknownListener,
        [switch]$RunningCore,
        [switch]$RunningAlpha,
        [switch]$OrphanService,
        [switch]$DuplicateService
    ) {
        $servicePid = 8101
        $service = [ordered]@{
            Name = 'clash_verge_service'
            State = 'Running'
            ProcessId = $servicePid
            PathName = '"' + $pinPaths.serviceExe258 + '"'
            StartName = 'LocalSystem'
        }
        $processes = [Collections.Generic.List[object]]::new()
        $processes.Add([PSCustomObject]@{
            Name = [IO.Path]::GetFileName($pinPaths.serviceExe258)
            ExecutablePath = $pinPaths.serviceExe258
            ProcessId = $servicePid
            ParentProcessId = 4
            SessionId = 0
            OwnerSid = 'S-1-5-18'
        })
        if ($OrphanService) { $processes.Clear() }
        if ($OrphanService -or $DuplicateService) {
            $serviceImagePid = if ($OrphanService) { 8111 } else { 8121 }
            $processes.Add([PSCustomObject]@{
                Name = [IO.Path]::GetFileName($pinPaths.serviceExe258)
                ExecutablePath = $pinPaths.serviceExe258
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

    function Invoke-CaptureOperatorScenario([string]$Name, [object]$Scenario) {
        $scenarioPath = Save-CaptureOperatorScenario -Name $Name -Scenario $Scenario
        return Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -RequestPath $seedPath -ScenarioPath $scenarioPath -TimeoutSeconds 30
    }

    function Assert-CaptureOperatorNegative([string]$Name, [object]$Scenario, [string]$Status, [string]$Reason) {
        $before = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        $invocation = Invoke-CaptureOperatorScenario -Name $Name -Scenario $Scenario
        $after = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        Assert-CaptureOperatorNoOutput -Before $before -After $after -Reason $Reason
        Assert-CaptureOperatorResponse -Invocation $invocation -ExpectedStatus $Status -ExpectedReason $Reason -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $pinPaths.serviceExe258 -OwnerSid $seedRequest.Observer.ExpectedOwnerSid
    }

    $operatorOutputsBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $operatorCaptureDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $operatorPlanDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $validOperator = Invoke-CaptureOperatorScenario -Name 'valid' -Scenario (New-CaptureOperatorScenario)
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
    $validOperatorPrivacyAudit = Get-CaptureOperatorPublicAudit -StdOut $validOperator.StdOut -StdErr $validOperator.StdErr -ExpectedStatus 'COMPLETE' -ProtectedValues @($stageRoot,$seedPath,$targetIdentity,$pinPaths.serviceExe258,$programFilesPath,[string]$seedRequest.Observer.ExpectedOwnerSid)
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
    Assert-PreflightTest (
        [string]$operatorCaptureReceipt.packageStageBinding.sourceManifestSha256 -ceq $manifestSha256 -and
        [string]$operatorCaptureReceipt.idleObservation.ServiceStatus -ceq 'Running' -and
        $operatorCaptureReceipt.idleObservation.CoreShouldBeRunning -is [bool] -and -not $operatorCaptureReceipt.idleObservation.CoreShouldBeRunning -and
        $operatorCaptureReceipt.idleObservation.ControllerListening -is [bool] -and -not $operatorCaptureReceipt.idleObservation.ControllerListening -and
        @($operatorCaptureReceipt.idleObservation.OwnedGuiProcessIds).Count -eq 0 -and
        @($operatorCaptureReceipt.idleObservation.OwnedCoreProcessIds).Count -eq 0 -and
        @($operatorCaptureReceipt.idleObservation.OwnedListenerProcessIds).Count -eq 0
    ) 'The public Capture receipt did not preserve the fresh owner-scoped idle observation and stage pin.'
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

    $wrongRootBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $wrongRoot = Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $fixtureRoot -ManifestSha256 $manifestSha256 -RequestPath $seedPath -ScenarioPath (Save-CaptureOperatorScenario -Name 'wrong-stage-root' -Scenario (New-CaptureOperatorScenario)) -TimeoutSeconds 30
    $wrongRootAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-CaptureOperatorNoOutput -Before $wrongRootBefore -After $wrongRootAfter -Reason 'wrong-stage-root'
    Assert-CaptureOperatorResponse -Invocation $wrongRoot -ExpectedStatus 'INCOMPLETE' -ExpectedReason 'stage-path' -StageRoot $fixtureRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $pinPaths.serviceExe258 -OwnerSid $seedRequest.Observer.ExpectedOwnerSid

    $wrongDigestBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $wrongDigest = Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $stageRoot -ManifestSha256 '0000000000000000000000000000000000000000000000000000000000000000' -RequestPath $seedPath -ScenarioPath (Save-CaptureOperatorScenario -Name 'wrong-stage-digest' -Scenario (New-CaptureOperatorScenario)) -TimeoutSeconds 30
    $wrongDigestAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-CaptureOperatorNoOutput -Before $wrongDigestBefore -After $wrongDigestAfter -Reason 'wrong-stage-digest'
    Assert-CaptureOperatorResponse -Invocation $wrongDigest -ExpectedStatus 'INCOMPLETE' -ExpectedReason 'stage-pin' -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $pinPaths.serviceExe258 -OwnerSid $seedRequest.Observer.ExpectedOwnerSid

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
            $alternate = Invoke-CaptureOperatorTestCommand -BootstrapPath $bootstrapPath -OperatorPath $operatorPath -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -RequestPath $seedPath -ScenarioPath (Save-CaptureOperatorScenario -Name ($pinName + '-alternate-pin') -Scenario (New-CaptureOperatorScenario)) -TimeoutSeconds 30
            $alternateAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
            Assert-CaptureOperatorNoOutput -Before $alternateBefore -After $alternateAfter -Reason 'alternate-stage-pin'
            Assert-CaptureOperatorResponse -Invocation $alternate -ExpectedStatus 'INCOMPLETE' -ExpectedReason 'stage-pin' -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $pinPaths.serviceExe258 -OwnerSid $seedRequest.Observer.ExpectedOwnerSid
            Assert-PreflightTest (-not $alternate.StdOut.Contains($alternatePath) -and -not $alternate.StdErr.Contains($alternatePath)) 'Capture operator disclosed an alternate seed path.'
        } finally {
            [IO.File]::WriteAllBytes($seedPath, $seedBytes)
            if (Test-Path -LiteralPath $alternatePath -PathType Leaf) { Remove-Item -LiteralPath $alternatePath -Force -ErrorAction Stop }
        }
        Assert-PreflightTest (-not (Test-Path -LiteralPath $alternatePath)) 'Alternate seed fixture cleanup failed.'
    }

    $staleSeed = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($seedBytes)) -ErrorAction Stop
    $staleSeed.Capture | Add-Member -MemberType NoteProperty -Name capturedAtUtc -Value ([DateTime]::UtcNow.AddMinutes(-6).ToString('o'))
    [IO.File]::WriteAllBytes($seedPath, [Text.UTF8Encoding]::new($false, $true).GetBytes((ConvertTo-Json -InputObject $staleSeed -Depth 20 -Compress -ErrorAction Stop)))
    try {
        Assert-CaptureOperatorNegative -Name 'stale-seed' -Scenario (New-CaptureOperatorScenario) -Status 'INCOMPLETE' -Reason 'stale-seed'
    } finally {
        [IO.File]::WriteAllBytes($seedPath, $seedBytes)
    }

    $programFilesOriginalBytes = [IO.File]::ReadAllBytes($programFilesPath)
    try {
        [IO.File]::WriteAllBytes($programFilesPath, [byte[]]@(9, 9, 9, 9))
        Assert-CaptureOperatorNegative -Name 'pin-drift' -Scenario (New-CaptureOperatorScenario) -Status 'INCOMPLETE' -Reason 'unknown-pin-drift'
    } finally {
        [IO.File]::WriteAllBytes($programFilesPath, $programFilesOriginalBytes)
    }
    Assert-PreflightTestSnapshot $operatorInputSnapshot $operatorTrackedPaths

    $wrongWriterManifest = ('0' * 64)
    if ($manifestSha256 -ceq $wrongWriterManifest) { $wrongWriterManifest = ('f' * 64) }
    $badCaptureRequest = [ordered]@{}
    foreach ($name in $writerRequest.Keys) { $badCaptureRequest[$name] = $writerRequest[$name] }
    $badCaptureRequest.ExpectedPackageManifestSha256 = $wrongWriterManifest
    $captureDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $badCapture = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Capture -Request $badCaptureRequest -TimeoutSeconds 30
    $captureDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    Assert-PreflightTest (
        $badCapture.ExitCode -ne 0 -and $null -eq $badCapture.Document -and
        [string]::IsNullOrEmpty($badCapture.StdOut) -and
        -not [string]::IsNullOrEmpty($badCapture.StdErr) -and
        $captureDirectoriesAfter.Count -eq $captureDirectoriesBefore.Count
    ) 'Invalid Capture stage pin was not rejected before output.'

    $captureInvocation = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Capture -Request $writerRequest -TimeoutSeconds 30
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
    $badPlan = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Plan -Request $planRequest -TimeoutSeconds 30
    $planDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    Assert-PreflightTest (
        $badPlan.ExitCode -ne 0 -and $null -eq $badPlan.Document -and
        [string]::IsNullOrEmpty($badPlan.StdOut) -and
        -not [string]::IsNullOrEmpty($badPlan.StdErr) -and
        $planDirectoriesAfter.Count -eq $planDirectoriesBefore.Count
    ) 'Invalid Plan stage pin was not rejected before output.'

    $planRequest.ExpectedPackageManifestSha256 = $manifestSha256
    $planInvocation = Invoke-PreflightTestCommand -ScriptPath $writerPath -WriterMode Plan -Request $planRequest -TimeoutSeconds 30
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
    $firstPreflight = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $plan.PlanSha256 -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 30
    Assert-PreflightReceipt -Invocation $firstPreflight -ExpectedResult 'PASS' -ExpectedExitCode 0 -ExpectedChildExitCode 0 -ExpectedTimedOut $false -StageRoot $stageRoot
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    $wrongPlan = ('0' * 64)
    if ($plan.PlanSha256 -ceq $wrongPlan) { $wrongPlan = ('f' * 64) }
    $failedPreflight = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $wrongPlan -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 30
    Assert-PreflightReceipt -Invocation $failedPreflight -ExpectedResult 'FAIL' -ExpectedExitCode 1 -ExpectedChildExitCode 1 -ExpectedTimedOut $false -StageRoot $stageRoot
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    $preflightDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $wrongManifest = ('0' * 64)
    if ($manifestSha256 -ceq $wrongManifest) { $wrongManifest = ('f' * 64) }
    $wrongBinding = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $plan.PlanSha256 -StageRoot $stageRoot -ManifestSha256 $wrongManifest -TimeoutSeconds 30
    $preflightDirectoriesAfter = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    Assert-PreflightTest ($wrongBinding.ExitCode -ne 0 -and $null -eq $wrongBinding.Document -and $preflightDirectoriesAfter.Count -eq $preflightDirectoriesBefore.Count) 'Invalid external stage pin was not rejected before output.'
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    $timeoutPreflight = Invoke-PreflightTestCommand -ScriptPath $scriptPath -PlanPath $plan.PlanPath -PlanSha256 $plan.PlanSha256 -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 1 -SyntheticDelaySeconds 10
    Assert-PreflightReceipt -Invocation $timeoutPreflight -ExpectedResult 'TIMEOUT' -ExpectedExitCode 124 -ExpectedChildExitCode $null -ExpectedTimedOut $true -StageRoot $stageRoot
    Assert-PreflightTestSnapshot $snapshot $trackedPaths

    # Issue 124: exercise the public staged transaction with real Capture, Plan, and Preflight receipts.
    $operatorPreflightReceiptPath = Join-Path (Join-Path $localRoot ('preflight-idle-' + [string]$validOperatorResult.receiptId)) 'result.json'
    $issue124Targets = @(`
        $guiPath, $serviceExePath, $programFilesPath, $serviceCorePath,`
        $operatorCaptureReceipt.rollbackState.gui.backup,`
        $operatorCaptureReceipt.rollbackState.serviceExe.backup,`
        $operatorCaptureReceipt.corePair.programFiles.backup,`
        $operatorCaptureReceipt.corePair.service.backup`
    ) + @($operatorCaptureReceipt.rollbackState.legacyState.files | Where-Object { $_.present } | ForEach-Object { [string]$_.path })
    $issue124Before = Get-PreflightTestSnapshot -Paths $issue124Targets
    $script:issue124ActionCalls = 0
    $script:issue124RestoreCalls = 0
    $script:issue124VerifyCalls = 0
    $script:issue124ActionSnapshot = $null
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
        ActionScript = {
            param($context)
            $script:issue124ActionCalls++
            [IO.File]::WriteAllBytes($guiPath, [byte[]]@(9, 9, 9, 124))
            $acl124 = Get-Acl -LiteralPath $guiPath -ErrorAction Stop
            $sid124 = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-111111111-222222222-333333333-12401')
            $rule124 = [Security.AccessControl.FileSystemAccessRule]::new(`
                $sid124,`
                [Security.AccessControl.FileSystemRights]::ReadAttributes,`
                [Security.AccessControl.AccessControlType]::Allow`
            )
            $null = $acl124.AddAccessRule($rule124)
            Set-Acl -LiteralPath $guiPath -AclObject $acl124 -ErrorAction Stop
            $script:issue124ActionSnapshot = Get-PreflightTestSnapshot -Paths $issue124Targets
            throw (New-CvrNativeProcessException -Role 'fixture-server' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $true)
        }.GetNewClosure()
        CandidateCheckScript = { return [bool]$true }
        RestoreScript = {
            param($context, $actionResult)
            $script:issue124RestoreCalls++
            [IO.File]::WriteAllText($issue124RestoreMarker, 'unexpected dependent restore')
            return 'unexpected-restore'
        }.GetNewClosure()
        VerifyScript = {
            param($context, $restoreResult, $actionResult)
            $script:issue124VerifyCalls++
            [IO.File]::WriteAllText($issue124VerifyMarker, 'unexpected dependent verify')
            return [bool]$true
        }.GetNewClosure()
    }
    function Invoke-PreflightTransactionInStageScope {
        param(
            [System.Collections.IDictionary]$Transaction,
            [Parameter(Mandatory = $true)][string]$StagedNetworkLabRoot
        )
        foreach ($name in @(`
            'windows_core_preimage_paths.ps1',`
            'windows_idle_baseline_guard.ps1',`
            'windows_legacy_state_transaction.ps1',`
            'windows_idle_transaction.ps1',`
            'windows_idle_capture_operator.ps1',`
            'windows_idle_target_runtime.ps1'`
        )) { . (Join-Path $StagedNetworkLabRoot $name) }
        $Transaction.CallbackFunctions = Get-CvrIdleCallbackFunctionContext
        if (-not $Transaction.CallbackFunctions.Contains('Assert-CvrIdleTargetCapture')) { throw 'Stage callback context omitted capture assertion.' }
        return Invoke-CvrIdlePreflightTargetTransaction @Transaction
    }
    $captureAssertFunction = 'Function:\Assert-CvrIdleTargetCapture'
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
    if ($script:issue124ActionCalls -ne 1) {
        throw 'Public issue 124 fixture failed before the action callback.'
    }
    $issue124After = Get-PreflightTestSnapshot -Paths $issue124Targets
    $issue124StatePreserved = $true
    foreach ($path in $issue124Targets) {
        if ($script:issue124ActionSnapshot[$path].Sha256 -cne $issue124After[$path].Sha256 -or`
            $script:issue124ActionSnapshot[$path].Sddl -cne $issue124After[$path].Sddl) { $issue124StatePreserved = $false }
    }
    $issue124RestoreMarkerExists = Test-Path -LiteralPath $issue124RestoreMarker
    $issue124VerifyMarkerExists = Test-Path -LiteralPath $issue124VerifyMarker
    $issue124SentinelChanged = (`
        $script:issue124ActionSnapshot[$guiPath].Sha256 -cne $issue124Before[$guiPath].Sha256 -and`
        $script:issue124ActionSnapshot[$guiPath].Sddl -cne $issue124Before[$guiPath].Sddl`
    )
    $issue124ErrorType = if ($issue124CallError) { $issue124CallError.GetBaseException().GetType().Name } else { $null }
    $issue124Summary = 'status={0} actionType={1} callError={2} restoreCalls={3} verifyCalls={4} restoreMarker={5} verifyMarker={6} sentinelChanged={7} statePreserved={8}' -f`
        $(if ($issue124Result) { $issue124Result.status } else { '<no-result>' }),`
        $(if ($issue124Result) { $issue124Result.actionErrorType } else { '<none>' }),`
        $issue124ErrorType,$script:issue124RestoreCalls,$script:issue124VerifyCalls,$issue124RestoreMarkerExists,$issue124VerifyMarkerExists,$issue124SentinelChanged,$issue124StatePreserved
    Write-Host ('Issue 124 public transaction fixture: ' + $issue124Summary)
    try {
        Assert-PreflightTest (`
            $issue124Result -and`
            $issue124Result.status -ceq 'RESTORE_FAILED' -and`
            $issue124Result.actionErrorType -ceq 'CvrNativeProcessException' -and`
            $issue124Result.actionFailurePhase -ceq 'action' -and`
            $script:issue124RestoreCalls -eq 0 -and`
            $script:issue124VerifyCalls -eq 0 -and`
            -not $issue124RestoreMarkerExists -and`
            -not $issue124VerifyMarkerExists -and`
            $issue124SentinelChanged -and`
            $issue124StatePreserved`
        ) ('Typed unconfirmed process stop did not suppress dependent restore/verify callbacks: ' + $issue124Summary)
    } finally {
        $null = Restore-CvrIdleFilePreimage -Entry $operatorCaptureReceipt.rollbackState.gui -Role 'gui' -ExpectedPath $guiPath -ExpectedLocalRoot $localRoot -ExpectedDirectory $programFilesDirectory -ExpectedSha256 $expectedPins.gui258
        Assert-PreflightTestSnapshot $issue124Before $issue124Targets
        Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'issue 124 wrapper fixture cleanup'
    }
    Remove-CvrSyntheticLegacyPreimage -Fixture $legacyFixture
    $legacyFixture = $null
    $script:legacyStateFixture = $null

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

} finally {
    try {
        if ($legacyFixture) { Remove-CvrSyntheticLegacyPreimage -Fixture $legacyFixture }
    } finally {
        try {
            if (Test-Path -LiteralPath $fixtureRoot -PathType Container) {
                Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction Stop
            }
        } finally {
            $env:APPDATA = $originalAppData
            $env:ProgramData = $originalProgramData
            $env:ProgramFiles = $originalProgramFiles
        }
    }
}
Write-Output 'Windows public Capture/Plan/Preflight, staged typed-stop transaction, and issue 124 public wrapper checks passed with synthetic owner, service, process, state, stage-pin, rollback, and cleanup inputs.'
