$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows_core_preimage_paths.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_baseline_guard.ps1')
. (Join-Path $PSScriptRoot 'windows_legacy_state_transaction.ps1')
$nativeWaitsPath = Join-Path $PSScriptRoot 'windows_native_waits.ps1'
if (Test-Path -LiteralPath $nativeWaitsPath -PathType Leaf) {
    . $nativeWaitsPath
}
if (-not ('Stcvrc.CvrNativeProcessException' -as [type])) {
    Add-Type -TypeDefinition @'
namespace Stcvrc {
    public sealed class CvrNativeProcessException : System.Exception {
        public string Role { get; private set; }
        public string Reason { get; private set; }
        public bool TreeStopped { get; private set; }
        public bool TimedOut { get; private set; }
        public bool HasExitCode { get; private set; }
        public int ExitCode { get; private set; }
        public long ElapsedMilliseconds { get; private set; }
        public CvrNativeProcessException(string role, string reason, bool treeStopped, bool timedOut, bool hasExitCode, int exitCode, long elapsedMilliseconds)
            : base("Native process " + role + " ended with " + reason + ".") {
            Role = role; Reason = reason; TreeStopped = treeStopped; TimedOut = timedOut;
            HasExitCode = hasExitCode; ExitCode = exitCode; ElapsedMilliseconds = elapsedMilliseconds;
        }
    }
}
'@ -ErrorAction Stop
}
. (Join-Path $PSScriptRoot 'windows_idle_transaction.ps1')
. (Join-Path $PSScriptRoot 'windows_idle_capture_operator.ps1')

function Assert-PreflightTest([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Invoke-CvrIdleTestCallbackFailure {
    throw 'synthetic acceptance failure after changes'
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

function Add-PreflightTestAclDrift([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),
        [Security.AccessControl.FileSystemRights]::Read,
        [Security.AccessControl.AccessControlType]::Allow
    )
    $null = $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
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
        ' resultExit=' + $reportedExit + ' processExit=' + $processExit + ' ' +
        (Get-CvrIdleOperatorFailureSummary -Child $Invocation) + '.')
    Assert-PreflightTest (
        -not $Invocation.StdOut.Contains($StageRoot) -and
        -not $Invocation.StdErr.Contains($StageRoot) -and
        -not $Invocation.StdOut.Contains($RequestPath) -and
        -not $Invocation.StdErr.Contains($RequestPath) -and
        -not $Invocation.StdOut.Contains($TargetIdentity) -and
        -not $Invocation.StdErr.Contains($TargetIdentity) -and
        -not $Invocation.StdOut.Contains($ServiceImagePath) -and
        -not $Invocation.StdErr.Contains($ServiceImagePath) -and
        -not $Invocation.StdOut.Contains($OwnerSid) -and
        -not $Invocation.StdErr.Contains($OwnerSid) -and
        -not $Invocation.StdOut.Contains('8101') -and
        -not $Invocation.StdOut.Contains('8102') -and
        -not $Invocation.StdOut.Contains('8103') -and
        -not $Invocation.StdOut.Contains('8111') -and
        -not $Invocation.StdOut.Contains('8121') -and
        -not $Invocation.StdErr.Contains('8101') -and
        -not $Invocation.StdErr.Contains('8102') -and
        -not $Invocation.StdErr.Contains('8103') -and
        -not $Invocation.StdErr.Contains('8111') -and
        -not $Invocation.StdErr.Contains('8121')
    ) 'Capture operator disclosed protected target data.'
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
$runtimeProbeProcesses = [Collections.Generic.List[System.Diagnostics.Process]]::new()
$runtimeProbeStopPaths = @()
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

    $legacyDiagnosticState = [PSCustomObject]@{
        files = @($legacyFixture.state.files | ForEach-Object {
            [PSCustomObject]@{ path=$_.path; present=$_.present; bytes=$_.bytes; sddl='invalid-sddl' }
        })
        registry = @($legacyFixture.state.registry)
    }
    $legacyDiagnosticMessage = $null
    try { Restore-CvrLegacyState -State $legacyDiagnosticState }
    catch { $legacyDiagnosticMessage = [string]$_.Exception.Message }
    try {
        $safeLegacyDiagnostic = '^CVR preimage rollback was incomplete: window-state\[0\]:acl-descriptor:[A-Za-z][A-Za-z0-9_.]{0,63}:0x[0-9A-F]{8}; window-state\[1\]:acl-descriptor:[A-Za-z][A-Za-z0-9_.]{0,63}:0x[0-9A-F]{8}\.$'
        Assert-PreflightTest (
            $legacyDiagnosticMessage -cmatch $safeLegacyDiagnostic -and
            $legacyDiagnosticMessage -notmatch [regex]::Escape($fixtureRoot) -and
            $legacyDiagnosticMessage -notmatch [regex]::Escape([string]$legacyFixture.fixtureId)
        ) 'Legacy restore did not expose stage-specific diagnostics without target data.'
    } finally {
        Restore-CvrLegacyState -State $legacyFixture.state
        Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'legacy restore diagnostic fixture cleanup'
    }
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
        if ($name -in @('gui258','serviceExe258')) { continue }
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
        'windows_idle_transaction.ps1',
        'windows_legacy_state_transaction.ps1',
        'windows_idle_preflight_package_writer.ps1',
        'windows_idle_preflight.ps1',
        'windows_idle_preflight_target_operator.ps1',
        'windows_idle_target_runtime.ps1',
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

$safeLegacyError = 'CVR preimage rollback was incomplete: window-state[0]:acl-descriptor:ArgumentException:0x80070057; window-state[1]:acl-descriptor:IOException:0x80070020.'
$legacyDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message $safeLegacyError
Assert-PreflightTest ($legacyDetails -ceq 'window-state[0]:acl-descriptor:ArgumentException:0x80070057; window-state[1]:acl-descriptor:IOException:0x80070020') 'Legacy restore parser must preserve only allowlisted stage, type, and HRESULT fields.'
$mixedSafeLegacyError = 'CVR preimage rollback was incomplete: window-state[0]:acl-descriptor:ArgumentException:0x80070057; window-state[1]:acl-descriptor:IOException:0x80070020; run-value[2]:registry-write:UnauthorizedAccessException:0x80070005.'
$mixedLegacyDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message $mixedSafeLegacyError
Assert-PreflightTest ($mixedLegacyDetails -ceq 'window-state[0]:acl-descriptor:ArgumentException:0x80070057; window-state[1]:acl-descriptor:IOException:0x80070020; run-value[2]:registry-write:UnauthorizedAccessException:0x80070005') 'Legacy restore parser must preserve allowlisted Run-value failure type and HRESULT without target data.'
$unsafeLegacyDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message ($safeLegacyError + ' C:\runner\private\fixture')
Assert-PreflightTest ($null -eq $unsafeLegacyDetails) 'Legacy restore parser must reject unclassified target data.'

$legacyMismatchBaseline = Get-CvrLegacyState
$legacyMismatchRegistry = @(
    foreach ($entry in @($legacyMismatchBaseline.registry)) {
        [PSCustomObject]@{
            hive = [string]$entry.hive
            name = [string]$entry.name
            present = [bool]$entry.present
            kind = $entry.kind
            data = $entry.data
        }
    }
)
$legacyMismatchRegistry[0].present = -not [bool]$legacyMismatchRegistry[0].present
$legacyMismatchRegistry[0].kind = 'String'
$legacyMismatchRegistry[0].data = 'SYNTHETIC_PRIVATE_REGISTRY_DATA'
$legacyMismatchExpected = [PSCustomObject]@{
    files = @($legacyMismatchBaseline.files)
    registry = $legacyMismatchRegistry
}
$legacyMismatchMessage = $null
try {
    Assert-CvrLegacyState -Expected $legacyMismatchExpected -Phase 'preimage restore'
} catch {
    $legacyMismatchMessage = [string]$_.Exception.Message
}
$legacyMismatchDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message $legacyMismatchMessage
Assert-PreflightTest ($legacyMismatchDetails -ceq 'run-value[0]:presence') 'Legacy restore diagnostics must preserve an indexed Run-value state mismatch without target data.'
Assert-PreflightTest ($legacyMismatchMessage -notmatch 'CurrentUser|LocalMachine|Clash Verge|SYNTHETIC_PRIVATE_REGISTRY_DATA') 'Legacy restore state-mismatch exception disclosed registry target data.'
$legacyRuntimeErrorMessage = 'CVR preimage rollback was incomplete: run-value[0]:registry-write:RuntimeException:0x80131501.'
$legacyRuntimeErrorDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message $legacyRuntimeErrorMessage
Assert-PreflightTest ($legacyRuntimeErrorDetails -ceq 'run-value[0]:registry-write:RuntimeException:0x80131501') 'Legacy restore diagnostics must preserve an indexed RuntimeException without target data.'
Assert-PreflightTest ($legacyRuntimeErrorDetails -notmatch 'CurrentUser|LocalMachine|Clash Verge|SYNTHETIC_PRIVATE_REGISTRY_DATA') 'Legacy RuntimeException diagnostic disclosed registry target data.'


$restoreDiagnostic = Get-CvrIdleRestoreDiagnosticSummary -Errors @(
    'gui-final:IOException',
    'idle-service-final:helper-exit=1',
    'recovery-verification:PreimageRestoreIncomplete'
)
Assert-PreflightTest ($restoreDiagnostic -ceq 'gui-final:IOException,idle-service-final:helper-exit=1,recovery-verification:PreimageRestoreIncomplete') 'Restore diagnostic must preserve only allowlisted failure stages, types, and helper exit code.'
$unsafeRestoreDiagnostic = Get-CvrIdleRestoreDiagnosticSummary -Errors @('idle-service-final:C:\runner\private\opaque')
Assert-PreflightTest ($unsafeRestoreDiagnostic -ceq 'unclassified') 'Restore diagnostic must redact unrecognized failure text.'
Assert-PreflightTest ($unsafeRestoreDiagnostic -notmatch 'private|opaque|runner') 'Restore diagnostic leaked an unrecognized value.'


    $trafficStartedUtc = [DateTime]::UtcNow.AddSeconds(-1)
    $trafficCompletedUtc = [DateTime]::UtcNow
    $trafficRequest = [PSCustomObject]@{
        challenge = 'b' * 32
        candidateCoreSha256 = 'a' * 64
        candidateGuiSha256 = 'c' * 64
        candidateServiceExeSha256 = 'd' * 64
        requiredProbes = [string[]]@('dns','http')
    }
    $trafficReceipt = [PSCustomObject]@{
        schemaVersion = 1
        status = 'PASS'
        challenge = $trafficRequest.challenge
        candidateCoreSha256 = $trafficRequest.candidateCoreSha256
        candidateGuiSha256 = $trafficRequest.candidateGuiSha256
        candidateServiceExeSha256 = $trafficRequest.candidateServiceExeSha256
        probes = @(
            [PSCustomObject]@{ protocol='dns'; passed=[bool]$true; observedAtUtcMs=[DateTimeOffset]::new($trafficStartedUtc.AddMilliseconds(250)).ToUnixTimeMilliseconds(); processId=8701; coreSha256=$trafficRequest.candidateCoreSha256 },
            [PSCustomObject]@{ protocol='http'; passed=[bool]$true; observedAtUtcMs=[DateTimeOffset]::new($trafficStartedUtc.AddMilliseconds(500)).ToUnixTimeMilliseconds(); processId=8701; coreSha256=$trafficRequest.candidateCoreSha256 }
        )
    }
    $validTrafficSummary = Assert-CvrIdleCandidateTrafficVerification -Verification $trafficReceipt -Request $trafficRequest -StartedUtc $trafficStartedUtc -CompletedUtc $trafficCompletedUtc
    Assert-PreflightTest ($validTrafficSummary.status -ceq 'PASS' -and @($validTrafficSummary.protocols).Count -eq 2 -and @($validTrafficSummary.processIds | Select-Object -Unique).Count -eq 1 -and $validTrafficSummary.candidateGuiSha256 -ceq $trafficRequest.candidateGuiSha256 -and $validTrafficSummary.candidateServiceExeSha256 -ceq $trafficRequest.candidateServiceExeSha256) 'A bound DNS/HTTP traffic receipt and all candidate pins were not accepted.'

    function Assert-CandidateTrafficRejected([object]$Verification,[object]$Request,[DateTime]$StartedUtc,[DateTime]$CompletedUtc,[string]$Reason) {
        $rejected = $false
        try { $null = Assert-CvrIdleCandidateTrafficVerification -Verification $Verification -Request $Request -StartedUtc $StartedUtc -CompletedUtc $CompletedUtc } catch { $rejected = $true }
        Assert-PreflightTest $rejected ('Invalid candidate traffic evidence was accepted: ' + $Reason)
    }
    $wrongTrafficChallenge = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $wrongTrafficChallenge.challenge = 'c' * 32
    Assert-CandidateTrafficRejected $wrongTrafficChallenge $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'challenge'
    $wrongTrafficHash = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $wrongTrafficHash.probes[1].coreSha256 = 'c' * 64
    Assert-CandidateTrafficRejected $wrongTrafficHash $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'core hash'
    $wrongTrafficGui = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $wrongTrafficGui.candidateGuiSha256 = 'd' * 64
    Assert-CandidateTrafficRejected $wrongTrafficGui $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'GUI SHA'
    $wrongTrafficService = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $wrongTrafficService.candidateServiceExeSha256 = 'e' * 64
    Assert-CandidateTrafficRejected $wrongTrafficService $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'service executable SHA'
    $missingTrafficProbe = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $missingTrafficProbe.probes = @($missingTrafficProbe.probes[0])
    Assert-CandidateTrafficRejected $missingTrafficProbe $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'missing protocol'
    $differentTrafficPid = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $differentTrafficPid.probes[1].processId = 8702
    Assert-CandidateTrafficRejected $differentTrafficPid $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'multiple process owners'
    $failedTrafficProbe = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $failedTrafficProbe.probes[0].passed = $false
    Assert-CandidateTrafficRejected $failedTrafficProbe $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'failed probe'
    $lateTrafficProbe = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $trafficReceipt -Depth 5 -Compress) -ErrorAction Stop
    $lateTrafficProbe.probes[1].observedAtUtcMs = [DateTimeOffset]::new($trafficCompletedUtc.AddSeconds(1)).ToUnixTimeMilliseconds()
    Assert-CandidateTrafficRejected $lateTrafficProbe $trafficRequest $trafficStartedUtc $trafficCompletedUtc 'out-of-window probe'

    $missingTrafficArguments = @{
        CaptureReceiptPath = (Join-Path $stageRoot 'local\capture-idle-00000000000000000000000000000000\capture.json')
        PlanPath = (Join-Path $stageRoot 'local\prepared-idle-00000000000000000000000000000000\plan.json')
        PreflightReceiptPath = (Join-Path $stageRoot 'local\preflight-idle-00000000000000000000000000000000\result.json')
        ExpectedPlanSha256 = 'a' * 64
        ExpectedStageRoot = $stageRoot
        ExpectedPackageManifestSha256 = $manifestSha256
        ExpectedTargetIdentity = 'synthetic-target'
        ExpectedPins = [ordered]@{}
        ExpectedCandidateGuiSha256 = 'b' * 64
        ExpectedCandidateServiceExeSha256 = 'c' * 64
        RequiredCandidateProbes = [string[]]@('dns','http')
        RecoveryVerificationScript = { param($request) return [bool]$true }
    }
    $missingTrafficOutputCounts = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $missingTrafficRefused = $false
    try { Invoke-CvrIdlePreflightTargetAcceptance @missingTrafficArguments } catch { $missingTrafficRefused = $_.Exception -is [System.Management.Automation.ParameterBindingException] }
    $missingTrafficAfterCounts = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-CaptureOperatorNoOutput -Before $missingTrafficOutputCounts -After $missingTrafficAfterCounts -Reason 'missing candidate traffic callback'
    Assert-PreflightTest $missingTrafficRefused 'Target acceptance ran without the mandatory traffic callback.'

    $missingRecoveryArguments = $missingTrafficArguments.Clone()
    $missingRecoveryArguments.CandidateTrafficScript = { param($request) throw 'This callback must not run.' }
    $null = $missingRecoveryArguments.Remove('RecoveryVerificationScript')
    $missingRecoveryOutputCounts = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $missingRecoveryRefused = $false
    try { Invoke-CvrIdlePreflightTargetAcceptance @missingRecoveryArguments } catch { $missingRecoveryRefused = $_.Exception -is [System.Management.Automation.ParameterBindingException] }
    $missingRecoveryAfterCounts = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-CaptureOperatorNoOutput -Before $missingRecoveryOutputCounts -After $missingRecoveryAfterCounts -Reason 'missing recovery verification callback'
    Assert-PreflightTest $missingRecoveryRefused 'Target acceptance ran without the mandatory recovery verification callback.'

    $programFilesDirectory = Join-Path $fixtureRoot 'program-files'
    $serviceDirectory = Join-Path $fixtureRoot 'service-core'
    $null = New-Item -ItemType Directory -Path $programFilesDirectory -ErrorAction Stop
    $null = Set-CvrIdleCaptureAcl -Path $programFilesDirectory -Directory
$aclBeforeDiagnostic = Get-Acl -LiteralPath $programFilesDirectory -ErrorAction Stop
try {
    Add-PreflightTestAclDrift -Path $programFilesDirectory
    $aclFailure = $null
    try { $null = Assert-CvrIdleCaptureAcl -Path $programFilesDirectory -Directory } catch { $aclFailure = [string]$_.Exception.Message }
    Assert-PreflightTest ($aclFailure -ceq 'Idle capture ACL validation failed: rule-count.') 'Idle capture ACL refusal did not return its safe rule-count reason.'
    Assert-PreflightTest ($aclFailure -notmatch 'SYNTHETIC_PRIVATE|program-files|S-1-') 'Idle capture ACL refusal exposed private details.'
} finally {
    Set-Acl -LiteralPath $programFilesDirectory -AclObject $aclBeforeDiagnostic -ErrorAction Stop
}
    $null = New-Item -ItemType Directory -Path $serviceDirectory -ErrorAction Stop
    $null = Set-CvrIdleCaptureAcl -Path $serviceDirectory -Directory
    $programFilesPath = Join-Path $programFilesDirectory 'verge-mihomo.exe'
    $serviceCorePath = Join-Path $serviceDirectory 'verge-mihomo.exe'
    $guiPath = Join-Path $programFilesDirectory 'Clash Verge.exe'
    $serviceExePath = Join-Path $serviceExeDirectory 'clash-verge-service.exe'
    Write-PreflightTestFile -Path $guiPath -Bytes $pinBytes.gui258 -Protected
    Write-PreflightTestFile -Path $serviceExePath -Bytes $pinBytes.serviceExe258 -Protected

    function Invoke-CvrPreimageBackupWithoutGetFileHash {
        param([string]$Root,[string]$SourcePath,[string]$ExpectedDirectory,[string]$ExpectedSha256)
        function Get-FileHash {
            throw [System.Management.Automation.CommandNotFoundException]::new('Get-FileHash')
        }
        if ((Get-Command Get-FileHash -ErrorAction Stop).CommandType -ne 'Function') {
            throw 'The synthetic missing-Get-FileHash guard was not installed.'
        }
        return Save-CvrIdleFilePreimageBackup -Root $Root -Role 'gui' -SourcePath $SourcePath -ExpectedDirectory $ExpectedDirectory -ExpectedSha256 $ExpectedSha256
    }
    $fileHashlessRoot = Join-Path $fixtureRoot 'file-preimage-without-get-file-hash'
    New-PreflightTestDirectory $fileHashlessRoot
    $guiExpectedSha256 = Get-CvrByteArraySha256 -Bytes $pinBytes.gui258
    $fileHashlessBackup = Invoke-CvrPreimageBackupWithoutGetFileHash -Root $fileHashlessRoot -SourcePath $guiPath -ExpectedDirectory $programFilesDirectory -ExpectedSha256 $guiExpectedSha256
    $fileHashlessBytes = Get-CvrIdleFilePreimageBackupBytes -Entry $fileHashlessBackup -Role 'gui' -ExpectedPath $guiPath -ExpectedLocalRoot $fileHashlessRoot -ExpectedDirectory $programFilesDirectory -ExpectedSha256 $guiExpectedSha256
    Assert-PreflightTest ((Get-CvrByteArraySha256 -Bytes $fileHashlessBytes) -ceq $guiExpectedSha256) 'Idle GUI preimage backup must remain hash-verified when Get-FileHash is unavailable.'
    $pinPaths.gui258 = $guiPath
    $pinPaths.serviceExe258 = $serviceExePath
    [IO.File]::WriteAllBytes($programFilesPath, [byte[]]@(2, 5, 8, 4))
    [IO.File]::WriteAllBytes($serviceCorePath, [byte[]]@(2, 5, 8, 5))
    $programFilesBackup = Save-CvrCorePreimageBackup -Root $localRoot -Label 'program-files' -SourcePath $programFilesPath -ExpectedSha256 (Get-FileHash -LiteralPath $programFilesPath -Algorithm SHA256).Hash
    $serviceBackup = Save-CvrCorePreimageBackup -Root $localRoot -Label 'service' -SourcePath $serviceCorePath -ExpectedSha256 (Get-FileHash -LiteralPath $serviceCorePath -Algorithm SHA256).Hash
    $defaultBackupStageRoot = Join-Path $fixtureRoot 'core-preimage-default-stage'
    $defaultBackupStageLocal = Join-Path $defaultBackupStageRoot 'local'
    $defaultBackupServiceData = Join-Path $fixtureRoot 'core-preimage-default-service-data'
    $defaultBackupServiceCores = Join-Path $defaultBackupServiceData 'cores'
    New-PreflightTestDirectory $defaultBackupStageRoot
    New-PreflightTestDirectory $defaultBackupStageLocal
    New-PreflightTestDirectory $defaultBackupServiceData
    New-PreflightTestDirectory $defaultBackupServiceCores
    $defaultBackupServiceCore = Join-Path $defaultBackupServiceCores 'verge-mihomo.exe'
    Write-PreflightTestFile -Path $defaultBackupServiceCore -Bytes ([byte[]]@(2, 5, 8, 6)) -Protected
    $defaultBackupRunnerTemp = Join-Path $fixtureRoot 'core-preimage-default-runner-temp'
    New-PreflightTestDirectory $defaultBackupRunnerTemp
    $originalStageRoot = $env:STCVRC_STAGE_ROOT
    $originalRunnerTemp = $env:RUNNER_TEMP
    $originalServiceData = $script:serviceData
    $originalIdleTargetRuntime = $script:idleTargetRuntime
    $defaultBackupPair = $null
    try {
        $env:STCVRC_STAGE_ROOT = $defaultBackupStageRoot
        $env:RUNNER_TEMP = $defaultBackupRunnerTemp
        $script:serviceData = $defaultBackupServiceData
        $script:idleTargetRuntime = $null
        $defaultBackupPair = & {
            . (Join-Path $PSScriptRoot 'windows_idle_target_runtime.ps1')
            function Assert-NoService { }
            function Assert-NoCvrProcesses { }
            return Get-CvrCorePairPreimage -InstallDirectory $programFilesDirectory
        }
        $expectedDefaultBackupRoot = [IO.Path]::GetFullPath($defaultBackupStageLocal).TrimEnd([char]92)
        foreach ($entry in @($defaultBackupPair.programFiles, $defaultBackupPair.service)) {
            $actualBackupRoot = [IO.Path]::GetFullPath([string]$entry.backupRoot).TrimEnd([char]92)
            Assert-PreflightTest ($actualBackupRoot -ieq $expectedDefaultBackupRoot) 'Core preimage backups must default to the verified stage local directory.'
            $actualBackupDirectory = [IO.Path]::GetDirectoryName([string]$entry.backup)
            $actualBackupParent = [IO.Path]::GetFullPath((Get-Item -LiteralPath $actualBackupDirectory -ErrorAction Stop).Parent.FullName).TrimEnd([char]92)
            Assert-PreflightTest ($actualBackupParent -ieq $expectedDefaultBackupRoot) 'Core preimage backup directory must be a direct child of the verified stage local directory.'
        }
    } finally {
        if ($defaultBackupPair) {
            foreach ($entry in @($defaultBackupPair.programFiles, $defaultBackupPair.service)) {
                $backupRoot = [IO.Path]::GetFullPath([string]$entry.backupRoot).TrimEnd([char]92)
                $backupDirectory = [IO.Path]::GetDirectoryName([string]$entry.backup)
                if (($backupRoot -ieq [IO.Path]::GetFullPath($defaultBackupStageLocal).TrimEnd([char]92) -or
                     $backupRoot -ieq [IO.Path]::GetFullPath($defaultBackupRunnerTemp).TrimEnd([char]92)) -and
                    (Test-Path -LiteralPath $backupDirectory -PathType Container)) {
                    $backupParent = [IO.Path]::GetFullPath((Get-Item -LiteralPath $backupDirectory -ErrorAction Stop).Parent.FullName).TrimEnd([char]92)
                    if ($backupParent -ieq $backupRoot) {
                        Remove-Item -LiteralPath $backupDirectory -Recurse -Force -ErrorAction Stop
                    }
                }
            }
        }
        $env:STCVRC_STAGE_ROOT = $originalStageRoot
        $env:RUNNER_TEMP = $originalRunnerTemp
        $script:serviceData = $originalServiceData
        $script:idleTargetRuntime = $originalIdleTargetRuntime
        Remove-Item -LiteralPath $defaultBackupStageRoot -Recurse -Force -ErrorAction Stop
        Remove-Item -LiteralPath $defaultBackupServiceData -Recurse -Force -ErrorAction Stop
        Remove-Item -LiteralPath $defaultBackupRunnerTemp -Recurse -Force -ErrorAction Stop
    }
    $externalCoreBackupRoot = Join-Path $fixtureRoot 'external-core-backups'
    New-PreflightTestDirectory $externalCoreBackupRoot
    $serviceExternalBackup = Save-CvrCorePreimageBackup -Root $externalCoreBackupRoot -Label 'service' -SourcePath $serviceCorePath -ExpectedSha256 (Get-FileHash -LiteralPath $serviceCorePath -Algorithm SHA256).Hash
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
                $bodyBytes = [Text.Encoding]::UTF8.GetBytes($body)
                $lineBreak = [string]([char]13) + [string]([char]10)
                $responseText = 'HTTP/1.1 200 OK' + $lineBreak + 'Content-Type: text/plain' + $lineBreak + 'Content-Length: ' + [string]$bodyBytes.Length + $lineBreak + 'Connection: close' + $lineBreak + $lineBreak
                $responseHeader = [Text.Encoding]::ASCII.GetBytes($responseText)
                $stream.Write($responseHeader,0,$responseHeader.Length)
                $stream.Write($bodyBytes,0,$bodyBytes.Length)
                $stream.Flush()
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
    $serviceProcess = Start-PreflightRuntimeProbeProcess -PowerShellPath $runtimeProbePowerShellPath -ScriptPath $runtimeProbeServiceScript -ScriptArguments @(
        '-PowerShellPath',$runtimeProbePowerShellPath,'-ServerPath',$runtimeProbeServerScript,
        '-PortsPath',$corePortsPath,'-StopPath',$coreStopPath,'-HttpCountPath',$coreHttpCountPath,
        '-DnsCountPath',$coreDnsCountPath,'-Challenge',$runtimeProbeChallenge,
        '-NoDnsResponsePath',$noDnsResponsePath,'-ChildPidPath',$corePidPath,
        '-ExpectedTarget',('http://probe.invalid:{0}/direct-sentinel' -f [int]$sentinelPorts.tcpPort),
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
            $result = Invoke-PreflightTestCommand -ScriptPath $stagedProbePath -ScriptArguments $arguments -StageRoot $stageRoot -ManifestSha256 $manifestSha256 -TimeoutSeconds 45
            Assert-PreflightTest (
                $result.StdOut -notmatch [regex]::Escape($fixtureRoot) -and
                $result.StdErr -notmatch [regex]::Escape($fixtureRoot) -and
                $result.StdOut -notmatch '127\.0\.0\.1|probe\.invalid|direct-sentinel' -and
                $result.StdErr -notmatch '127\.0\.0\.1|probe\.invalid|direct-sentinel'
            ) ('Runtime probe result disclosed fixture endpoint data for case ' + $Name + '.')
            return $result
        } finally {
            Remove-Item -LiteralPath $requestPath -Force -ErrorAction Stop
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
    $seedInput = [ordered]@{
        Capture = [ordered]@{
            installDirectory = [IO.Path]::GetFullPath($programFilesDirectory)
            guiSha256 = [string]$expectedPins.gui258
            targetIdentity = $targetIdentity
            coreShouldBeRunning = [bool]$false
            corePair = $capture.corePair
            legacyState = $legacyFixture.state
            pinnedFiles = $pinnedFiles
        }
        ExpectedTargetIdentity = $targetIdentity
        ExpectedPins = $expectedPins
        Observer = [ordered]@{
            ExpectedOwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            ExpectedSessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
            ExpectedServiceAccountSid = 'S-1-5-18'
        }
    }
    if (-not (Get-Command ConvertTo-CvrIdleCaptureSeedJson -CommandType Function -ErrorAction SilentlyContinue)) {
        throw 'Capture seed must project ACL objects to the bounded SDDL representation.'
    }
    $seedJson = ConvertTo-CvrIdleCaptureSeedJson -Seed $seedInput
    $seedRoundTrip = ConvertFrom-Json -InputObject $seedJson -ErrorAction Stop
    if ([string]$seedRoundTrip.Capture.installDirectory -cne [string]$seedInput.Capture.installDirectory -or
        [string]$seedRoundTrip.Capture.guiSha256 -cne [string]$seedInput.Capture.guiSha256 -or
        [string]$seedRoundTrip.Capture.targetIdentity -cne [string]$targetIdentity -or
        [string]$seedRoundTrip.ExpectedTargetIdentity -cne [string]$targetIdentity -or
        [string]$seedRoundTrip.Observer.ExpectedOwnerSid -cne [string]$seedInput.Observer.ExpectedOwnerSid -or
        [int]$seedRoundTrip.Observer.ExpectedSessionId -ne [int]$seedInput.Observer.ExpectedSessionId -or
        [string]$seedRoundTrip.Observer.ExpectedServiceAccountSid -cne [string]$seedInput.Observer.ExpectedServiceAccountSid) {
        throw 'Capture seed serialization changed the target or observer identity.'
    }
    foreach ($pinName in $expectedPins.Keys) {
        if ([string]$seedRoundTrip.ExpectedPins.$pinName -cne [string]$expectedPins[$pinName] -or
            [string]$seedRoundTrip.Capture.pinnedFiles.$pinName -cne [string]$pinnedFiles[$pinName]) {
            throw 'Capture seed serialization changed a pinned target file.'
        }
    }
    foreach ($role in @('programFiles', 'service')) {
        $source = $capture.corePair[$role]
        if ($source.acl -isnot [Security.AccessControl.FileSecurity]) {
            throw 'Capture seed serialization changed the in-memory core rollback ACL.'
        }
        $serialized = $seedRoundTrip.Capture.corePair.$role
        foreach ($field in @('path', 'pathPin', 'backup', 'backupPathPin', 'backupRoot', 'backupSddl', 'backupDirectorySddl', 'sha256', 'sddl')) {
            if ([string]$serialized.$field -cne [string]$source.$field) {
                throw 'Capture seed serialization changed the core rollback preimage.'
            }
        }
        $aclProperties = @($serialized.acl.PSObject.Properties | ForEach-Object { $_.Name })
        if ($aclProperties.Count -ne 1 -or $aclProperties[0] -cne 'Sddl' -or
            [string]$serialized.acl.Sddl -cne [string]$source.sddl) {
            throw 'Capture seed serialization did not preserve the bounded core ACL representation.'
        }
    }
    $legacySourceFiles = @($legacyFixture.state.files)
    $legacySerializedFiles = @($seedRoundTrip.Capture.legacyState.files)
    if ($legacySerializedFiles.Count -ne $legacySourceFiles.Count) {
        throw 'Capture seed serialization changed the legacy file preimage count.'
    }
    for ($index = 0; $index -lt $legacySourceFiles.Count; $index++) {
        $sourceFile = $legacySourceFiles[$index]
        $serializedFile = $legacySerializedFiles[$index]
        $bytesChanged = (($null -eq $sourceFile.bytes) -ne ($null -eq $serializedFile.bytes))
        if ($null -ne $sourceFile.bytes -and [string]$sourceFile.bytes -cne [string]$serializedFile.bytes) { $bytesChanged = $true }
        if ($sourceFile.present -and $sourceFile.acl -isnot [Security.AccessControl.FileSecurity]) {
            throw 'Capture seed serialization changed the in-memory legacy rollback ACL.'
        }
        if ($serializedFile.PSObject.Properties['acl'] -or
            [string]$serializedFile.path -cne [string]$sourceFile.path -or
            [bool]$serializedFile.present -ne [bool]$sourceFile.present -or
            $bytesChanged -or
            [string]$serializedFile.sddl -cne [string]$sourceFile.sddl) {
            throw 'Capture seed serialization changed the legacy file preimage.'
        }
    }
    $legacySourceRegistry = @($legacyFixture.state.registry)
    $legacySerializedRegistry = @($seedRoundTrip.Capture.legacyState.registry)
    if ($legacySerializedRegistry.Count -ne $legacySourceRegistry.Count) {
        throw 'Capture seed serialization changed the legacy registry preimage count.'
    }
    for ($index = 0; $index -lt $legacySourceRegistry.Count; $index++) {
        $sourceValue = $legacySourceRegistry[$index]
        $serializedValue = $legacySerializedRegistry[$index]
        $kindChanged = (($null -eq $sourceValue.kind) -ne ($null -eq $serializedValue.kind))
        if ($null -ne $sourceValue.kind -and [string]$sourceValue.kind -cne [string]$serializedValue.kind) { $kindChanged = $true }
        $dataChanged = (($null -eq $sourceValue.data) -ne ($null -eq $serializedValue.data))
        if ($null -ne $sourceValue.data -and [string]$sourceValue.data -cne [string]$serializedValue.data) { $dataChanged = $true }
        if ([string]$serializedValue.hive -cne [string]$sourceValue.hive -or
            [string]$serializedValue.name -cne [string]$sourceValue.name -or
            [bool]$serializedValue.present -ne [bool]$sourceValue.present -or
            $kindChanged -or $dataChanged) {
            throw 'Capture seed serialization changed the legacy registry preimage.'
        }
    }
    $seedWarningCheck = ConvertTo-Json -InputObject $seedRoundTrip -Depth 16 -Compress -ErrorAction Stop -WarningAction Stop
    if ([string]::IsNullOrWhiteSpace($seedWarningCheck)) {
        throw 'Capture seed serialization returned an empty JSON document.'
    }

    foreach ($role in @('programFiles', 'service')) {
        $entry = $capture.corePair[$role]
        $entry.acl = [ordered]@{ Sddl = [string]$entry.sddl }
    }
    $capture.capturedAtUtc = $capture.capturedAtUtc.ToString('o')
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
    $outsideStageSeed = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($seedBytes)) -ErrorAction Stop
    foreach ($field in @('backup','backupPathPin','backupRoot','backupSddl','backupDirectorySddl')) {
        $outsideStageSeed.Capture.corePair.service.$field = [string]$serviceExternalBackup.$field
    }
    $outsideStageSeedBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes(
        (ConvertTo-Json -InputObject $outsideStageSeed -Depth 20 -Compress -ErrorAction Stop)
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
        $manifestPath, $programFilesPath, $serviceCorePath, $guiPath, $serviceExePath,
        $programFilesBackup.backup, $serviceBackup.backup, $serviceExternalBackup.backup, $seedPath
    ) + @($legacyFixture.state.files | Where-Object { $_.present } | ForEach-Object { $_.path }) +
        @($pinPaths.Values) + @($operatorStageFiles | ForEach-Object { Join-Path $networkLabStageRoot $_ })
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

    Write-Output 'idle-preflight-fixture: before-external-service-core-preimage-reject'
    [IO.File]::WriteAllBytes($seedPath, $outsideStageSeedBytes)
    try {
        $externalCorePreimageBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        $externalCorePreimage = Invoke-CaptureOperatorScenario -Name 'external-service-core-preimage' -Scenario (New-CaptureOperatorScenario)
        $externalCorePreimageAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        Assert-CaptureOperatorNoOutput -Before $externalCorePreimageBefore -After $externalCorePreimageAfter -Reason 'external-service-core-preimage'
        Assert-CaptureOperatorResponse -Invocation $externalCorePreimage -ExpectedStatus 'INCOMPLETE' -ExpectedReason 'rollback-state' -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $pinPaths.serviceExe258 -OwnerSid $seedRequest.Observer.ExpectedOwnerSid
    } finally {
        [IO.File]::WriteAllBytes($seedPath, $seedBytes)
    }
    Write-Output 'idle-preflight-fixture: external-service-core-preimage-rejected'
    $operatorOutputsBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $operatorCaptureDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'capture-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $operatorPlanDirectoriesBefore = @(Get-ChildItem -LiteralPath $localRoot -Directory -Filter 'prepared-idle-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    Write-Output 'idle-preflight-fixture: before-valid-capture'
    $validOperator = Invoke-CaptureOperatorScenario -Name 'valid' -Scenario (New-CaptureOperatorScenario)
    Write-Output 'idle-preflight-fixture: after-valid-capture'
    $validOperatorResult = $validOperator.Document
    $observedStatus = if ($validOperatorResult -and [string]$validOperatorResult.status -in @('COMPLETE','REFUSED','INCOMPLETE')) { [string]$validOperatorResult.status } else { 'other' }
    $observedReason = if ($validOperatorResult -and [string]$validOperatorResult.reason -match '^[a-z][a-z0-9-]{0,63}$') { [string]$validOperatorResult.reason } else { 'other' }
    $observedResult = if ($validOperatorResult -and [string]$validOperatorResult.result -in @('PASS','FAIL','TIMEOUT','UNKNOWN')) { [string]$validOperatorResult.result } else { 'other' }
    $observedResultExitCode = if ($validOperatorResult -and ($validOperatorResult.exitCode -is [int] -or $validOperatorResult.exitCode -is [long])) { [string]$validOperatorResult.exitCode } else { 'missing' }
    $observedProcessExitCode = if ($validOperator.ExitCode -is [int] -or $validOperator.ExitCode -is [long]) { [string]$validOperator.ExitCode } else { 'missing' }
    $observedTimedOut = if ($validOperatorResult -and $validOperatorResult.timedOut -is [bool]) { [string]$validOperatorResult.timedOut } else { 'missing' }
    $observedChildStopped = if ($validOperatorResult -and $validOperatorResult.childStopped -is [bool]) { [string]$validOperatorResult.childStopped } else { 'missing' }
    $observedChildExitCode = if ($validOperatorResult -and ($validOperatorResult.childExitCode -is [int] -or $validOperatorResult.childExitCode -is [long])) { [string]$validOperatorResult.childExitCode } else { 'missing' }
    $stderrPresent = -not [string]::IsNullOrEmpty($validOperator.StdErr)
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
    ) ("The public Capture operator did not complete Capture/Plan/Preflight with distinct PASS evidence. status=$observedStatus reason=$observedReason result=$observedResult resultExit=$observedResultExitCode processExit=$observedProcessExitCode timedOut=$observedTimedOut childStopped=$observedChildStopped childExitCode=$observedChildExitCode stderrPresent=$stderrPresent.")

    $finalRestoreStageContracts = @(
        [PSCustomObject]@{ Stage='restore-final-gui-preimage'; Operation='Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.gui' }
        [PSCustomObject]@{ Stage='restore-final-service-exe-preimage'; Operation='Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.serviceExe' }
        [PSCustomObject]@{ Stage='restore-final-core-pair-preimage'; Operation='Restore-CvrCorePairPreimage -Preimage $capture.corePair' }
        [PSCustomObject]@{ Stage='restore-final-legacy-preimage'; Operation='Restore-CvrLegacyState -State $capture.legacyState' }
        [PSCustomObject]@{ Stage='restore-final-service-precondition'; Operation="Get-InstalledCvrDirectory -ExpectedVersion '2.5.8'" }
        [PSCustomObject]@{ Stage='restore-idle-service'; Operation="Install-CvrIdleService -Version '2.5.8'" }
        [PSCustomObject]@{ Stage='restore-final-core-pair-verify'; Operation='Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase ''final idle rollback''' }
        [PSCustomObject]@{ Stage='restore-final-legacy-verify'; Operation='Assert-CvrLegacyState -Expected $capture.legacyState -Phase ''final idle rollback''' }
        [PSCustomObject]@{ Stage='restore-final-file-preimage-verify'; Operation='Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $context.ExpectedPins' }
        [PSCustomObject]@{ Stage='restore-final-idle-baseline-verify'; Operation="Get-CvrIdleBaselineObservation -Version '2.5.8'" }
        [PSCustomObject]@{ Stage='restore-final-error-summary'; Operation='Get-CvrIdleRestoreDiagnosticSummary -Errors $restoreErrors.ToArray()' }
        [PSCustomObject]@{ Stage='restore-final-return'; Operation='return $restored' }
    )
    $finalRestoreOperatorPath = Join-Path $networkLabStageRoot 'windows_idle_preflight_target_operator.ps1'
    $finalRestoreSource = [IO.File]::ReadAllText($finalRestoreOperatorPath, [Text.UTF8Encoding]::new($false, $true))
    $preimageRestoreStart = $finalRestoreSource.IndexOf('$preimageRestore = {', [StringComparison]::Ordinal)
    Assert-PreflightTest ($preimageRestoreStart -ge 0) 'The preimage restore closure is missing.'
    $preimageRestoreEnd = -1
    if ($preimageRestoreStart -ge 0) {
        $preimageRestoreEnd = $finalRestoreSource.IndexOf('Invoke-CvrIdleStoppedMutation -StopScript $stopScript -MutationScript $preimageRestore', $preimageRestoreStart, [StringComparison]::Ordinal)
    }
    Assert-PreflightTest ($preimageRestoreEnd -gt $preimageRestoreStart) 'The preimage restore closure boundary is missing.'
    $preimageRestoreSource = ''
    if ($preimageRestoreEnd -gt $preimageRestoreStart) {
        $preimageRestoreSource = $finalRestoreSource.Substring($preimageRestoreStart, $preimageRestoreEnd - $preimageRestoreStart)
    }
    Assert-PreflightTest ($preimageRestoreSource.Contains('[Parameter(Mandatory = $true)][scriptblock]$recoveryVerificationCallback')) 'The preimage restore closure must receive its recovery callback explicitly.'
    Assert-PreflightTest ($finalRestoreSource.Contains('-MutationArguments @($progressState, $recoveryVerificationScript)')) 'The stopped preimage restore call must pass the recovery callback explicitly.'
    $preimageRestoreStageContracts = @(
        [PSCustomObject]@{ Stage='restore-preimage-gui-file'; Trace='Write-Host ''Idle preimage stage=restore-preimage-gui-file'''; Operation='Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.gui' }
        [PSCustomObject]@{ Stage='restore-preimage-service-exe-file'; Trace='Write-Host ''Idle preimage stage=restore-preimage-service-exe-file'''; Operation='Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.serviceExe' }
        [PSCustomObject]@{ Stage='restore-preimage-core-pair'; Trace='Write-Host ''Idle preimage stage=restore-preimage-core-pair'''; Operation='Restore-CvrCorePairPreimage -Preimage $capture.corePair -HelperVersion' }
        [PSCustomObject]@{ Stage='restore-preimage-legacy-state'; Trace='Write-Host ''Idle preimage stage=restore-preimage-legacy-state'''; Operation='Restore-CvrLegacyState -State $capture.legacyState' }
        [PSCustomObject]@{ Stage='restore-preimage-core-pair-verify'; Trace='Write-Host ''Idle preimage stage=restore-preimage-core-pair-verify'''; Operation='Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase ''before native 2.5.8 rollback acceptance''' }
        [PSCustomObject]@{ Stage='restore-preimage-legacy-verify'; Trace='Write-Host ''Idle preimage stage=restore-preimage-legacy-verify'''; Operation='Assert-CvrLegacyState -Expected $capture.legacyState -Phase ''before native 2.5.8 rollback acceptance''' }
        [PSCustomObject]@{ Stage='restore-preimage-file-verify'; Trace='Write-Host ''Idle preimage stage=restore-preimage-file-verify'''; Operation='Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $context.ExpectedPins' }
        [PSCustomObject]@{ Stage='restore-preimage-service-verify'; Trace='Write-Host ''Idle preimage stage=restore-preimage-service-verify'''; Operation='Assert-NoService' }
        [PSCustomObject]@{ Stage='restore-preimage-process-verify'; Trace='Write-Host ''Idle preimage stage=restore-preimage-process-verify'''; Operation='Assert-NoCvrProcesses' }
        [PSCustomObject]@{ Stage='restore-preimage-recovery-acceptance'; Trace='Write-Host ''Idle preimage stage=restore-preimage-recovery-acceptance'''; Operation='Invoke-CvrIdleCallback -Callback $recoveryVerificationCallback -FunctionContext $callbackFunctions -Arguments @($recoveryRequest)' }
    )
    $callbackEntryTraceOffset = $preimageRestoreSource.IndexOf("Write-Host 'Idle preimage callback entered.'", [StringComparison]::Ordinal)
    $firstPreimageStageOffset = $preimageRestoreSource.IndexOf("`$restoreProgressState.RestoreStep = 'restore-preimage-gui-file'", [StringComparison]::Ordinal)
    Assert-PreflightTest ($callbackEntryTraceOffset -ge 0 -and $firstPreimageStageOffset -gt $callbackEntryTraceOffset) 'The preimage callback must emit its entry trace before the first stage.'
    foreach ($stageContract in $preimageRestoreStageContracts) {
        $stageMarker = "`$restoreProgressState.RestoreStep = '$($stageContract.Stage)'"
        $markerOffset = $preimageRestoreSource.IndexOf($stageMarker, [StringComparison]::Ordinal)
        $operationOffset = -1
        if ($markerOffset -ge 0) {
            $operationOffset = $preimageRestoreSource.IndexOf([string]$stageContract.Operation, $markerOffset, [StringComparison]::Ordinal)
        }
        Assert-PreflightTest ($markerOffset -ge 0 -and $operationOffset -gt $markerOffset) ('Preimage rollback must publish its safe stage marker before ' + $stageContract.Stage + '.')
        $traceOffset = $preimageRestoreSource.IndexOf([string]$stageContract.Trace, [StringComparison]::Ordinal)
        Assert-PreflightTest ($traceOffset -ge 0 -and $traceOffset -lt $markerOffset) ('Preimage rollback must emit its allowlisted stage trace before ' + $stageContract.Stage + '.')
    }
    Write-Output ('idle-preflight-fixture: preimage-restore-stage-contracts=' + $preimageRestoreStageContracts.Count)
    $preimageMutationTraceContracts = @(
        [PSCustomObject]@{ Stage='restore-preimage-gui-file'; Operation='Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.gui'; MarkerSetTrace="Write-Host 'Idle preimage marker-set=restore-preimage-gui-file'"; SuccessTrace="Write-Host 'Idle preimage result=restore-preimage-gui-file status=success'"; FailureTrace="Write-Host ('Idle preimage result=restore-preimage-gui-file status=failure error_type={0} hresult=0x{1}'"; ErrorAppend="$restoreErrors.Add('gui-preimage:" }
        [PSCustomObject]@{ Stage='restore-preimage-service-exe-file'; Operation='Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.serviceExe'; MarkerSetTrace="Write-Host 'Idle preimage marker-set=restore-preimage-service-exe-file'"; SuccessTrace="Write-Host 'Idle preimage result=restore-preimage-service-exe-file status=success'"; FailureTrace="Write-Host ('Idle preimage result=restore-preimage-service-exe-file status=failure error_type={0} hresult=0x{1}'"; ErrorAppend="$restoreErrors.Add('service-exe-preimage:" }
        [PSCustomObject]@{ Stage='restore-preimage-core-pair'; Operation='Restore-CvrCorePairPreimage -Preimage $capture.corePair -HelperVersion ''2.5.8'''; MarkerSetTrace="Write-Host 'Idle preimage marker-set=restore-preimage-core-pair'"; SuccessTrace="Write-Host 'Idle preimage result=restore-preimage-core-pair status=success'"; FailureTrace="Write-Host ('Idle preimage result=restore-preimage-core-pair status=failure error_type={0} hresult=0x{1}'"; ErrorAppend="$restoreErrors.Add('core-pair-preimage:" }
        [PSCustomObject]@{ Stage='restore-preimage-legacy-state'; Operation='Restore-CvrLegacyState -State $capture.legacyState'; MarkerSetTrace="Write-Host 'Idle preimage marker-set=restore-preimage-legacy-state'"; SuccessTrace="Write-Host 'Idle preimage result=restore-preimage-legacy-state status=success'"; FailureTrace="Write-Host ('Idle preimage result=restore-preimage-legacy-state status=failure error_type={0} hresult=0x{1}'"; ErrorAppend="$restoreErrors.Add('legacy-preimage:" }
    )
    foreach ($traceContract in $preimageMutationTraceContracts) {
        $stageMarker = "`$restoreProgressState.RestoreStep = '$($traceContract.Stage)'"
        $markerOffset = $finalRestoreSource.IndexOf($stageMarker, [StringComparison]::Ordinal)
        $markerSetOffset = $finalRestoreSource.IndexOf([string]$traceContract.MarkerSetTrace, [StringComparison]::Ordinal)
        $operationOffset = $finalRestoreSource.IndexOf([string]$traceContract.Operation, [StringComparison]::Ordinal)
        $successOffset = $finalRestoreSource.IndexOf([string]$traceContract.SuccessTrace, [StringComparison]::Ordinal)
        $failureOffset = $finalRestoreSource.IndexOf([string]$traceContract.FailureTrace, [StringComparison]::Ordinal)
        $errorAppendOffset = $finalRestoreSource.IndexOf([string]$traceContract.ErrorAppend, [StringComparison]::Ordinal)
        Assert-PreflightTest ($markerOffset -ge 0 -and $markerSetOffset -gt $markerOffset -and $operationOffset -gt $markerSetOffset) ('Preimage marker must be observed after assignment and before ' + $traceContract.Stage + '.')
        Assert-PreflightTest ($successOffset -gt $operationOffset -and $failureOffset -gt $operationOffset -and $errorAppendOffset -gt $failureOffset) ('Preimage operation must emit a safe success or failure result for ' + $traceContract.Stage + '.')
    }
    Write-Output ('idle-preflight-fixture: preimage-mutation-traces=' + $preimageMutationTraceContracts.Count)

    foreach ($stageContract in $finalRestoreStageContracts) {
        $stageMarker = "`$restoreProgressState.RestoreStep = '$($stageContract.Stage)'"
        $markerOffset = $finalRestoreSource.IndexOf($stageMarker, [StringComparison]::Ordinal)
        $operationOffset = -1
        if ($markerOffset -ge 0) {
            $operationOffset = $finalRestoreSource.IndexOf([string]$stageContract.Operation, $markerOffset, [StringComparison]::Ordinal)
        }
        Assert-PreflightTest ($markerOffset -ge 0 -and $operationOffset -gt $markerOffset) ('Final rollback must publish its safe stage marker before ' + $stageContract.Stage + '.')
    }
    Write-Output ('idle-preflight-fixture: final-restore-stage-contracts=' + $finalRestoreStageContracts.Count)
    $expectedPublicFields = @('childExitCode','childStopped','exitCode','planSha256','reason','receiptId','result','sourceManifestSha256','status','timedOut')
    $actualPublicFields = @($validOperatorResult.PSObject.Properties.Name | Sort-Object)
    $publicSchemaMatches = ($actualPublicFields -join '|') -ceq ($expectedPublicFields -join '|')
    Write-Output ('idle-preflight-fixture: public-schema=' + $publicSchemaMatches.ToString().ToLowerInvariant())
    Assert-PreflightTest $publicSchemaMatches 'The public Capture operator returned an unexpected field set.'
    Write-Output 'idle-preflight-fixture: public-schema-asserted'
    $publicDataWithoutOpaqueTokens = $validOperator.StdOut
    foreach ($field in @('receiptId','planSha256','sourceManifestSha256')) {
        $publicDataWithoutOpaqueTokens = $publicDataWithoutOpaqueTokens.Replace([string]$validOperatorResult.$field, '')
    }
    $disclosureFlags = [ordered]@{
        stageRoot = [bool]$validOperator.StdOut.Contains($stageRoot)
        seedPath = [bool]$validOperator.StdOut.Contains($seedPath)
        targetIdentity = [bool]$validOperator.StdOut.Contains($targetIdentity)
        serviceImage = [bool]$validOperator.StdOut.Contains($pinPaths.serviceExe258)
        programFiles = [bool]$validOperator.StdOut.Contains($programFilesPath)
        ownerSid = [bool]$validOperator.StdOut.Contains([string]$seedRequest.Observer.ExpectedOwnerSid)
        marker8101 = [bool]$publicDataWithoutOpaqueTokens.Contains('8101')
        marker8102 = [bool]$publicDataWithoutOpaqueTokens.Contains('8102')
    }
    $safeFlags = @(
        foreach ($marker in $disclosureFlags.GetEnumerator()) {
            $flag = if ($marker.Value) { 'true' } else { 'false' }
            "$($marker.Key)=$flag"
        }
    ) -join ' '
    Write-Output ('idle-preflight-fixture: disclosure-flags ' + $safeFlags)
    Assert-PreflightTest (
        -not $disclosureFlags.stageRoot -and
        -not $disclosureFlags.seedPath -and
        -not $disclosureFlags.targetIdentity -and
        -not $disclosureFlags.serviceImage -and
        -not $disclosureFlags.programFiles -and
        -not $disclosureFlags.ownerSid -and
        -not $disclosureFlags.marker8101 -and
        -not $disclosureFlags.marker8102
    ) 'The public Capture operator disclosed protected target data.'
    Write-Output 'idle-preflight-fixture: disclosure-asserted'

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
    $packagedRestoreContext = [PSCustomObject]@{
        Capture = ConvertTo-CvrIdleTransactionCapture -Receipt $operatorCaptureReceipt
        StageRoot = $stageRoot
        SourceManifestSha256 = $manifestSha256
        ExpectedPins = $expectedPins
    }
    $expectedOperatorInstallDirectory = [string]$operatorCaptureReceipt.rollbackState.installDirectory
    $expectedOperatorLegacyState = $operatorCaptureReceipt.rollbackState.legacyState
    $convertedLegacyStateProperty = $packagedRestoreContext.Capture.PSObject.Properties['legacyState']
    $convertedLegacyState = if ($convertedLegacyStateProperty) { $convertedLegacyStateProperty.Value } else { $null }
    $convertedLegacyStateMatches = $null -ne $expectedOperatorLegacyState -and $null -ne $convertedLegacyState
    if ($convertedLegacyStateMatches) {
        $expectedLegacyFiles = @($expectedOperatorLegacyState.files)
        $convertedLegacyFiles = @($convertedLegacyState.files)
        $expectedLegacyRegistry = @($expectedOperatorLegacyState.registry)
        $convertedLegacyRegistry = @($convertedLegacyState.registry)
        $convertedLegacyStateMatches = $expectedLegacyFiles.Count -eq $convertedLegacyFiles.Count -and
            $expectedLegacyRegistry.Count -eq $convertedLegacyRegistry.Count
        for ($index = 0; $convertedLegacyStateMatches -and $index -lt $expectedLegacyFiles.Count; $index++) {
            $expectedFile = $expectedLegacyFiles[$index]
            $convertedFile = $convertedLegacyFiles[$index]
            if ([string]$expectedFile.path -cne [string]$convertedFile.path -or
                [bool]$expectedFile.present -ne [bool]$convertedFile.present -or
                [string]$expectedFile.bytes -cne [string]$convertedFile.bytes -or
                [string]$expectedFile.sddl -cne [string]$convertedFile.sddl) {
                $convertedLegacyStateMatches = $false
            }
        }
        for ($index = 0; $convertedLegacyStateMatches -and $index -lt $expectedLegacyRegistry.Count; $index++) {
            $expectedValue = $expectedLegacyRegistry[$index]
            $convertedValue = $convertedLegacyRegistry[$index]
            if ([string]$expectedValue.hive -cne [string]$convertedValue.hive -or
                [string]$expectedValue.name -cne [string]$convertedValue.name -or
                [bool]$expectedValue.present -ne [bool]$convertedValue.present -or
                [string]$expectedValue.kind -cne [string]$convertedValue.kind -or
                [string]$expectedValue.data -cne [string]$convertedValue.data) {
                $convertedLegacyStateMatches = $false
            }
        }
    }
    Assert-PreflightTest $convertedLegacyStateMatches 'Transaction Capture conversion did not preserve the validated legacy preimage required by restore.'

    Assert-PreflightTest (
        -not [string]::IsNullOrWhiteSpace($expectedOperatorInstallDirectory) -and
        [string]$operatorCaptureReceipt.installDirectory -ieq $expectedOperatorInstallDirectory -and
        [string]$packagedRestoreContext.Capture.installDirectory -ieq $expectedOperatorInstallDirectory
    ) 'Capture receipt and conversion did not preserve the verified install directory.'
    $packagedRestoreValid = Assert-CvrIdlePackagedRestoreState -Context $packagedRestoreContext -Restored $packagedRestoreContext.Capture.idleObservation
    Assert-PreflightTest ($packagedRestoreValid -is [bool] -and $packagedRestoreValid) 'Packaged restore verification required a successful Action result.'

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
        [string]$operatorPlanRecord.packageStageBinding.sourceManifestSha256 -ceq $manifestSha256 -and
        [string]$operatorPlanRecord.installDirectory -ieq $expectedOperatorInstallDirectory
    ) 'The public Plan record did not match its digest, trusted stage pin, and verified install directory.'
    $operatorPreflightInvocation = [PSCustomObject]@{
        ExitCode = [int]$validOperatorResult.exitCode
        StdOut = [string]$validOperator.StdOut
        StdErr = [string]$validOperator.StdErr
        Document = $validOperatorResult
    }
    Assert-PreflightReceipt -Invocation $operatorPreflightInvocation -ExpectedResult 'PASS' -ExpectedExitCode 0 -ExpectedChildExitCode 0 -ExpectedTimedOut $false -StageRoot $stageRoot

    $operatorPreflightReceiptPath = Join-Path (Join-Path $localRoot ('preflight-idle-' + [string]$validOperatorResult.receiptId)) 'result.json'
    $operatorCaptureReceipt = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($operatorCaptureReceiptPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop

    $dependencyOutputBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $wrongDependencyPlanSha = 'f' * 64
    if ($wrongDependencyPlanSha -ceq [string]$validOperatorResult.planSha256) { $wrongDependencyPlanSha = 'e' * 64 }
    $dependencyLoadError = $null
    try {
        $null = Invoke-CvrIdlePreflightTargetAcceptance `
            -CaptureReceiptPath $operatorCaptureReceiptPath `
            -PlanPath $operatorPlanPath `
            -PreflightReceiptPath $operatorPreflightReceiptPath `
            -ExpectedPlanSha256 $wrongDependencyPlanSha `
            -ExpectedStageRoot $stageRoot `
            -ExpectedPackageManifestSha256 $manifestSha256 `
            -ExpectedTargetIdentity $targetIdentity `
            -ExpectedPins $expectedPins `
            -ExpectedCandidateGuiSha256 $expectedPins.gui258 `
            -ExpectedCandidateServiceExeSha256 $expectedPins.serviceExe258 `
            -RequiredCandidateProbes @('dns','http') `
            -CandidateTrafficScript { throw 'Unexpected candidate action.' } `
            -RecoveryVerificationScript { throw 'Unexpected recovery action.' } `
            -NativeFailures ([Collections.Generic.List[string]]::new()) `
            -NativeIntervals ([Collections.Generic.List[object]]::new()) `
            -PhaseBoundaries ([Collections.Generic.List[object]]::new())
        throw 'Expected the intentionally incorrect Plan SHA to be rejected.'
    } catch {
        $dependencyLoadError = $_
    }
    $dependencyOutputAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-PreflightTest (
        $dependencyLoadError -and
        [string]$dependencyLoadError.Exception.Message -ceq 'Idle handoff Plan or stage pin mismatch.' -and
        [string]$dependencyLoadError.ScriptStackTrace -match 'Invoke-CvrIdlePreflightTargetTransaction' -and
        $dependencyOutputBefore.Capture -eq $dependencyOutputAfter.Capture -and
        $dependencyOutputBefore.Plan -eq $dependencyOutputAfter.Plan -and
        $dependencyOutputBefore.Preflight -eq $dependencyOutputAfter.Preflight
    ) 'The target operator did not load its stage dependencies and refuse the wrong Plan pin before action.'

    $wrongTargetPins = [ordered]@{}
    foreach ($pinName in $expectedPins.Keys) { $wrongTargetPins[$pinName] = [string]$expectedPins[$pinName] }
    $wrongTargetPinValue = '0' * 64
    if ($wrongTargetPinValue -ceq [string]$expectedPins.candidateCore) { $wrongTargetPinValue = '1' * 64 }
    $wrongTargetPins['candidateCore'] = $wrongTargetPinValue
    $pinMismatchOutputBefore = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    $pinMismatchError = $null
    try {
        $null = Invoke-CvrIdlePreflightTargetAcceptance `
            -CaptureReceiptPath $operatorCaptureReceiptPath `
            -PlanPath $operatorPlanPath `
            -PreflightReceiptPath $operatorPreflightReceiptPath `
            -ExpectedPlanSha256 ([string]$validOperatorResult.planSha256) `
            -ExpectedStageRoot $stageRoot `
            -ExpectedPackageManifestSha256 $manifestSha256 `
            -ExpectedTargetIdentity $targetIdentity `
            -ExpectedPins $wrongTargetPins `
            -ExpectedCandidateGuiSha256 $expectedPins.gui258 `
            -ExpectedCandidateServiceExeSha256 $expectedPins.serviceExe258 `
            -RequiredCandidateProbes @('dns','http') `
            -CandidateTrafficScript { throw 'Unexpected candidate action.' } `
            -RecoveryVerificationScript { throw 'Unexpected recovery action.' } `
            -NativeFailures ([Collections.Generic.List[string]]::new()) `
            -NativeIntervals ([Collections.Generic.List[object]]::new()) `
            -PhaseBoundaries ([Collections.Generic.List[object]]::new())
        throw 'Expected the intentionally incorrect candidate pin to be rejected.'
    } catch {
        $pinMismatchError = $_
    }
    $pinMismatchOutputAfter = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
    Assert-PreflightTest (
        $pinMismatchError -and
        [string]$pinMismatchError.Exception.Message -ceq 'Idle handoff pins differ from the approved inputs.' -and
        [string]$pinMismatchError.ScriptStackTrace -match 'Invoke-CvrIdlePreflightTargetTransaction' -and
        $pinMismatchOutputBefore.Capture -eq $pinMismatchOutputAfter.Capture -and
        $pinMismatchOutputBefore.Plan -eq $pinMismatchOutputAfter.Plan -and
        $pinMismatchOutputBefore.Preflight -eq $pinMismatchOutputAfter.Preflight
    ) 'The target operator did not preserve the expected pin set and reject pin drift before action.'
    Assert-PreflightTestSnapshot $operatorInputSnapshot $operatorTrackedPaths
    $handoffTargets = @(
        $guiPath, $serviceExePath, $programFilesPath, $serviceCorePath,
        $operatorCaptureReceipt.rollbackState.gui.backup,
        $operatorCaptureReceipt.rollbackState.serviceExe.backup
    ) + @($legacyFixture.state.files | Where-Object { $_.present } | ForEach-Object { $_.path })
    $handoffSnapshot = Get-PreflightTestSnapshot -Paths $handoffTargets
    $script:syntheticCandidateRunning = $false
    $script:preflightHandoffActionCalls = 0
    $script:preflightHandoffCandidateChecks = 0
    $script:preflightHandoffRestoreCalls = 0
    $script:preflightHandoffVerifyCalls = 0
    $script:transactionNegativeActionCalls = 0
    $candidateGuiBytes = [byte[]]@(9, 9, 9, 1)
    $candidateServiceBytes = [byte[]]@(9, 9, 9, 2)
    $candidateCheckBytes = [Text.UTF8Encoding]::new($false).GetBytes('{"fixture":"synthetic-candidate","state":"changed"}')
    $expectedCandidateGuiSha256 = Get-CvrByteArraySha256 -Bytes $candidateGuiBytes
    $expectedCandidateServiceSha256 = Get-CvrByteArraySha256 -Bytes $candidateServiceBytes
    $refreshObservation = {
        param($freshCapture)
        $observed = $freshCapture.idleObservation
        if ($script:syntheticCandidateRunning) {
            $observed = [ordered]@{}
            foreach ($key in $freshCapture.idleObservation.Keys) { $observed[$key] = $freshCapture.idleObservation[$key] }
            $observed.OwnedCoreProcessIds = [int[]]@(8199)
        }
        return [PSCustomObject]@{
            SampledAtUtc = [DateTime]::UtcNow
            Observation = $observed
            Observer = $freshCapture.rollbackState.observer
        }
    }
    $candidateAction = {
        param($context)
        $script:preflightHandoffActionCalls++
        $script:syntheticCandidateRunning = $true
        $candidateCoreBytes = [IO.File]::ReadAllBytes([string]$context.Capture.pinnedFiles.candidateCore)
        [IO.File]::WriteAllBytes($guiPath, $candidateGuiBytes)
        [IO.File]::WriteAllBytes($serviceExePath, $candidateServiceBytes)
        [IO.File]::WriteAllBytes([string]$context.Capture.corePair.programFiles.path, $candidateCoreBytes)
        [IO.File]::WriteAllBytes([string]$context.Capture.corePair.service.path, $candidateCoreBytes)
        foreach ($path in @($guiPath,$serviceExePath,$programFilesPath,$serviceCorePath)) {
            Add-PreflightTestAclDrift -Path $path
        }
        foreach ($entry in @($context.Capture.rollbackState.legacyState.files)) {
            if ($entry.present) {
                [IO.File]::WriteAllBytes([string]$entry.path, $candidateCheckBytes)
                Add-PreflightTestAclDrift -Path ([string]$entry.path)
            }
        }
        foreach ($entry in @($context.Capture.rollbackState.legacyState.registry)) {
            if ($entry.present) {
                Set-CvrLegacyRunValue -Hive ([string]$entry.hive) -Name ([string]$entry.name) -Kind ([string]$entry.kind) -Data 'STCVRC-synthetic-candidate'
            }
        }
        $trafficRequest = [PSCustomObject]@{
            challenge = 'd' * 32
            candidateCoreSha256 = [string]$context.ExpectedPins.candidateCore
            candidateGuiSha256 = $expectedCandidateGuiSha256
            candidateServiceExeSha256 = $expectedCandidateServiceSha256
            requiredProbes = [string[]]@('dns','http')
        }
        $trafficCompletedUtc = [DateTime]::UtcNow
        $trafficStartedUtc = $trafficCompletedUtc.AddSeconds(-1)
        $trafficVerification = [PSCustomObject]@{
            schemaVersion = 1
            status = 'PASS'
            challenge = $trafficRequest.challenge
            candidateCoreSha256 = $trafficRequest.candidateCoreSha256
            candidateGuiSha256 = $trafficRequest.candidateGuiSha256
            candidateServiceExeSha256 = $trafficRequest.candidateServiceExeSha256
            probes = @(
                [PSCustomObject]@{ protocol='dns'; passed=[bool]$true; observedAtUtcMs=[DateTimeOffset]::new($trafficStartedUtc.AddMilliseconds(250)).ToUnixTimeMilliseconds(); processId=8102; coreSha256=$trafficRequest.candidateCoreSha256 },
                [PSCustomObject]@{ protocol='http'; passed=[bool]$true; observedAtUtcMs=[DateTimeOffset]::new($trafficStartedUtc.AddMilliseconds(500)).ToUnixTimeMilliseconds(); processId=8102; coreSha256=$trafficRequest.candidateCoreSha256 }
            )
        }
        return [PSCustomObject]@{
            candidateCoreSha256 = (Get-FileHash -LiteralPath ([string]$context.Capture.pinnedFiles.candidateCore) -Algorithm SHA256).Hash.ToLowerInvariant()
            programFilesCoreSha256 = (Get-FileHash -LiteralPath $programFilesPath -Algorithm SHA256).Hash.ToLowerInvariant()
            serviceCoreSha256 = (Get-FileHash -LiteralPath $serviceCorePath -Algorithm SHA256).Hash.ToLowerInvariant()
            guiSha256 = (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant()
            serviceExeSha256 = (Get-FileHash -LiteralPath $serviceExePath -Algorithm SHA256).Hash.ToLowerInvariant()
            trafficRequest = $trafficRequest
            trafficVerification = $trafficVerification
            trafficStartedUtc = $trafficStartedUtc
            trafficCompletedUtc = $trafficCompletedUtc
        }
    }
    $candidateCheck = {
        param($context, $actionResult)
        $script:preflightHandoffCandidateChecks++
        $legacyFileCount = @($context.Capture.rollbackState.legacyState.files | Where-Object { $_.present }).Count
        $legacyAclDriftCount = 0
        foreach ($entry in @($context.Capture.rollbackState.legacyState.files | Where-Object { $_.present })) {
            if ((Get-Acl -LiteralPath ([string]$entry.path)).Sddl -cne [string]$entry.sddl) { $legacyAclDriftCount++ }
        }
        $trafficVerification = Assert-CvrIdleCandidateTrafficVerification -Verification $actionResult.trafficVerification -Request $actionResult.trafficRequest -StartedUtc $actionResult.trafficStartedUtc -CompletedUtc $actionResult.trafficCompletedUtc
        return (
            $script:syntheticCandidateRunning -and
            [string]$actionResult.candidateCoreSha256 -ceq [string]$context.ExpectedPins.candidateCore -and
            [string]$actionResult.programFilesCoreSha256 -ceq [string]$context.ExpectedPins.candidateCore -and
            [string]$actionResult.serviceCoreSha256 -ceq [string]$context.ExpectedPins.candidateCore -and
            (Get-Acl -LiteralPath $guiPath).Sddl -cne [string]$context.Capture.rollbackState.gui.sddl -and
            (Get-Acl -LiteralPath $serviceExePath).Sddl -cne [string]$context.Capture.rollbackState.serviceExe.sddl -and
            (Get-Acl -LiteralPath $programFilesPath).Sddl -cne [string]$context.Capture.corePair.programFiles.sddl -and
            (Get-Acl -LiteralPath $serviceCorePath).Sddl -cne [string]$context.Capture.corePair.service.sddl -and
            $legacyAclDriftCount -eq $legacyFileCount -and
            [string]$actionResult.guiSha256 -ceq $expectedCandidateGuiSha256 -and
            [string]$actionResult.serviceExeSha256 -ceq $expectedCandidateServiceSha256 -and
            $trafficVerification.status -ceq 'PASS' -and
            @($trafficVerification.protocols).Count -eq 2
        )
    }
    $restoreAction = {
        param($context, $actionResult)
        $script:preflightHandoffRestoreCalls++
        try {
            Restore-CvrCoreFilePreimage -Entry $context.Capture.corePair.programFiles -Role 'Program Files'
            Restore-CvrCoreFilePreimage -Entry $context.Capture.corePair.service -Role 'service'
            $null = Restore-CvrIdleFilePreimage -Entry $context.Capture.rollbackState.gui -Role 'gui' -ExpectedPath $guiPath -ExpectedLocalRoot $localRoot -ExpectedDirectory $programFilesDirectory -ExpectedSha256 ([string]$context.ExpectedPins.gui258)
            $null = Restore-CvrIdleFilePreimage -Entry $context.Capture.rollbackState.serviceExe -Role 'service-exe' -ExpectedPath $serviceExePath -ExpectedLocalRoot $localRoot -ExpectedDirectory $serviceExeDirectory -ExpectedSha256 ([string]$context.ExpectedPins.serviceExe258)
            Restore-CvrLegacyState -State $context.Capture.rollbackState.legacyState
            return 'synthetic-idle-restored'
        } finally {
            $script:syntheticCandidateRunning = $false
        }
    }
    $verifyRestore = {
        param($context, $restoreResult, $actionResult)
        $script:preflightHandoffVerifyCalls++
        Assert-CvrLegacyState -Expected $context.Capture.rollbackState.legacyState -Phase 'synthetic handoff verification'
        return ($restoreResult -ceq 'synthetic-idle-restored')
    }
    $transactionArguments = @{
        CaptureReceiptPath = $operatorCaptureReceiptPath
        PlanPath = $operatorPlanPath
        PreflightReceiptPath = $operatorPreflightReceiptPath
        ExpectedPlanSha256 = [string]$validOperatorResult.planSha256
        ExpectedStageRoot = $stageRoot
        ExpectedPackageManifestSha256 = $manifestSha256
        ExpectedTargetIdentity = $targetIdentity
        ExpectedPins = $expectedPins
        RefreshObservationScript = $refreshObservation
        ActionScript = $candidateAction
        CandidateCheckScript = $candidateCheck
        RestoreScript = $restoreAction
        VerifyScript = $verifyRestore
    }
    function Invoke-PreflightTransactionInStageScope {
        param(
            [System.Collections.IDictionary]$Transaction,
            [Parameter(Mandatory = $true)][string]$StagedNetworkLabRoot
        )
        foreach ($name in @(
            'windows_core_preimage_paths.ps1',
            'windows_idle_baseline_guard.ps1',
            'windows_legacy_state_transaction.ps1',
            'windows_idle_transaction.ps1',
            'windows_idle_capture_operator.ps1',
            'windows_idle_target_runtime.ps1'
        )) {
            . (Join-Path $StagedNetworkLabRoot $name)
        }
        $Transaction.CallbackFunctions = Get-CvrIdleCallbackFunctionContext
        if (-not $Transaction.CallbackFunctions.Contains('Assert-CvrIdleTargetCapture')) { throw 'Stage callback context omitted capture assertion.' }
        return Invoke-CvrIdlePreflightTargetTransaction @Transaction
    }
    # Prevent script-scope helpers from masking closure scope loss in the staged operator.
    $captureAssertFunction = 'Function:\Assert-CvrIdleTargetCapture'
    if (-not (Test-Path -LiteralPath $captureAssertFunction)) { throw 'Scope fixture could not find the shared capture assertion.' }
    Remove-Item -LiteralPath $captureAssertFunction -ErrorAction Stop
    try {
        $handoff = Invoke-PreflightTransactionInStageScope -Transaction $transactionArguments -StagedNetworkLabRoot $networkLabStageRoot
    } finally {
        . (Join-Path $PSScriptRoot 'windows_idle_transaction.ps1')
    }
    $handoffAccepted = (
        $handoff.status -ceq 'PASS' -and
        $null -eq $handoff.actionErrorType -and
        $null -eq $handoff.restoreErrorType -and
        $script:preflightHandoffActionCalls -eq 1 -and
        $script:preflightHandoffCandidateChecks -eq 1 -and
        $script:preflightHandoffRestoreCalls -eq 1 -and
        -not $script:syntheticCandidateRunning
    )
    if (-not $handoffAccepted) {
        $handoffType = '<null>'
        $handoffCount = 0
        $handoffStatus = '<missing>'
        $handoffActionErrorType = '<missing>'
        $handoffRestoreErrorType = '<missing>'
        if ($null -ne $handoff) {
            if ($handoff -is [PSCustomObject]) {
                $handoffType = 'PSCustomObject'
                $handoffCount = @($handoff.PSObject.Properties).Count
            } elseif ($handoff -is [System.Collections.IDictionary]) {
                $handoffType = 'IDictionary'
                $handoffCount = $handoff.Count
            } elseif ($handoff -is [System.Collections.ICollection]) {
                $handoffType = 'ICollection'
                $handoffCount = $handoff.Count
            } else {
                $handoffType = '<other>'
                $handoffCount = @($handoff.PSObject.Properties).Count
            }
            $statusProperty = $handoff.PSObject.Properties['status']
            if ($statusProperty) {
                if ([string]$statusProperty.Value -cin @('PASS','ACTION_FAILED_RESTORED','RESTORE_FAILED')) {
                    $handoffStatus = [string]$statusProperty.Value
                } else {
                    $handoffStatus = '<other>'
                }
            }
            $actionErrorProperty = $handoff.PSObject.Properties['actionErrorType']
            if ($actionErrorProperty) {
                if ($null -eq $actionErrorProperty.Value) {
                    $handoffActionErrorType = $null
                } elseif ($actionErrorProperty.Value -is [string] -and
                    [string]$actionErrorProperty.Value -match '^[A-Za-z][A-Za-z0-9_.]{0,63}$') {
                    $handoffActionErrorType = [string]$actionErrorProperty.Value
                } else {
                    $handoffActionErrorType = '<other>'
                }
            }
            $restoreErrorProperty = $handoff.PSObject.Properties['restoreErrorType']
            if ($restoreErrorProperty) {
                if ($null -eq $restoreErrorProperty.Value) {
                    $handoffRestoreErrorType = $null
                } elseif ($restoreErrorProperty.Value -is [string] -and
                    [string]$restoreErrorProperty.Value -match '^[A-Za-z][A-Za-z0-9_.]{0,63}$') {
                    $handoffRestoreErrorType = [string]$restoreErrorProperty.Value
                } else {
                    $handoffRestoreErrorType = '<other>'
                }
            }
        }
        $failurePhase = if ($script:preflightHandoffRestoreCalls -eq 0) { 'before-restore' } elseif ($script:preflightHandoffVerifyCalls -gt 0) { 'verify' } else { 'restore-callback' }
        $failureEvidence = [ordered]@{
            phase = $failurePhase
            status = $handoffStatus
            actionErrorType = $handoffActionErrorType
            restoreErrorType = $handoffRestoreErrorType
            resultType = $handoffType
            resultCount = [int]$handoffCount
            actionCalls = [int]$script:preflightHandoffActionCalls
            candidateCheckCalls = [int]$script:preflightHandoffCandidateChecks
            restoreCalls = [int]$script:preflightHandoffRestoreCalls
            verifyCalls = [int]$script:preflightHandoffVerifyCalls
            syntheticCandidateRunning = [bool]$script:syntheticCandidateRunning
        }
        $evidenceJson = ConvertTo-Json -InputObject $failureEvidence -Compress -Depth 3 -ErrorAction Stop
        throw ("The verified public Preflight handoff did not run candidate acceptance and exact restore. evidence=" + $evidenceJson)
    }
    Assert-PreflightTestSnapshot $handoffSnapshot $handoffTargets
    Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'successful candidate handoff'

    $rejectedCandidateArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $rejectedCandidateArguments[$key] = $transactionArguments[$key] }
    $rejectedCandidateArguments.CandidateCheckScript = {
        param($context, $actionResult)
        $invalidReceipt = $actionResult.trafficVerification
        $invalidReceipt.challenge = 'e' * 32
        $null = Assert-CvrIdleCandidateTrafficVerification -Verification $invalidReceipt -Request $actionResult.trafficRequest -StartedUtc $actionResult.trafficStartedUtc -CompletedUtc $actionResult.trafficCompletedUtc
        return [bool]$true
    }
    $candidateRejected = Invoke-CvrIdlePreflightTargetTransaction @rejectedCandidateArguments
    $candidateRejectedLocation = [string]$candidateRejected.actionFailureLocation
    if ($candidateRejectedLocation -notmatch '^[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$') { $candidateRejectedLocation = 'invalid' }
    $candidateRejectedRestoreLocation = [string]$candidateRejected.restoreFailureLocation
    if ($candidateRejectedRestoreLocation -notmatch '^[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$') { $candidateRejectedRestoreLocation = 'invalid' }
    $candidateRejectedSummary = "status=$($candidateRejected.status) actionType=$($candidateRejected.actionErrorType) actionPhase=$($candidateRejected.actionFailurePhase) actionLocation=$candidateRejectedLocation restoreType=$($candidateRejected.restoreErrorType) restorePhase=$($candidateRejected.restoreFailurePhase) restoreLocation=$candidateRejectedRestoreLocation restoreCalls=$script:preflightHandoffRestoreCalls candidateRunning=$script:syntheticCandidateRunning"
    Assert-PreflightTest (
        $candidateRejected.status -ceq 'ACTION_FAILED_RESTORED' -and
        $candidateRejected.actionErrorType -ceq 'RuntimeException' -and
        $candidateRejected.actionFailurePhase -ceq 'candidate-check' -and
        $candidateRejected.actionFailureLocation -match '^[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$' -and
        $candidateRejected.restoreErrorType -ceq $null -and
        $script:preflightHandoffRestoreCalls -eq 2 -and
        -not $script:syntheticCandidateRunning
    ) ('A rejected candidate identity/traffic result did not trigger restoration: ' + $candidateRejectedSummary)
    Assert-PreflightTestSnapshot $handoffSnapshot $handoffTargets
    Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'candidate rejection restore'

    $failedActionArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $failedActionArguments[$key] = $transactionArguments[$key] }
    $failureProgressState = [ordered]@{ ActionStep = 'not-started'; RestoreStep = 'not-started' }
    $failedActionArguments.ProgressState = $failureProgressState
    $failedActionArguments.ActionScript = {
        param($context)
        $failureProgressState.ActionStep = 'synthetic-action-callback'
        $script:preflightHandoffActionCalls++
        $script:syntheticCandidateRunning = $true
        $candidateCoreBytes = [IO.File]::ReadAllBytes([string]$context.Capture.pinnedFiles.candidateCore)
        [IO.File]::WriteAllBytes($guiPath, $candidateGuiBytes)
        [IO.File]::WriteAllBytes($serviceExePath, $candidateServiceBytes)
        [IO.File]::WriteAllBytes($programFilesPath, $candidateCoreBytes)
        [IO.File]::WriteAllBytes($serviceCorePath, $candidateCoreBytes)
        foreach ($path in @($guiPath, $serviceExePath, $programFilesPath, $serviceCorePath)) { Add-PreflightTestAclDrift -Path $path }
        foreach ($entry in @($context.Capture.rollbackState.legacyState.files)) {
            if ($entry.present) {
                [IO.File]::WriteAllBytes([string]$entry.path, $candidateCheckBytes)
                Add-PreflightTestAclDrift -Path ([string]$entry.path)
            }
        }
        foreach ($entry in @($context.Capture.rollbackState.legacyState.registry)) {
            if ($entry.present) { Set-CvrLegacyRunValue -Hive ([string]$entry.hive) -Name ([string]$entry.name) -Kind ([string]$entry.kind) -Data 'STCVRC-synthetic-failure' }
        }
        Invoke-CvrIdleTestCallbackFailure
    }
    $actionFailure = Invoke-CvrIdlePreflightTargetTransaction @failedActionArguments
    Assert-PreflightTest (
        $actionFailure.status -ceq 'ACTION_FAILED_RESTORED' -and
        $actionFailure.actionErrorType -ceq 'RuntimeException' -and
        $actionFailure.actionFailurePhase -ceq 'action' -and
        $actionFailure.actionFailureStep -ceq 'synthetic-action-callback' -and
        $actionFailure.actionFailureLocation -match '^[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$' -and
        @($actionFailure.actionFailureFrames).Count -gt 0 -and
        @($actionFailure.actionFailureFrames | Where-Object { $_ -match '@test_windows_idle_preflight\.ps1:' }).Count -gt 0 -and
        @($actionFailure.actionFailureFrames | Where-Object { $_ -match '^Invoke-CvrIdleTestCallbackFailure@test_windows_idle_preflight\.ps1:' }).Count -gt 0 -and
        @($actionFailure.actionFailureFrames | Where-Object { $_ -notmatch '^(?:<ScriptBlock>|[A-Za-z][A-Za-z0-9_.-]{0,127})@(?:test_)?windows_[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$' }).Count -eq 0 -and
        $actionFailure.restoreErrorType -ceq $null -and
        $script:preflightHandoffRestoreCalls -eq 3 -and
        -not $script:syntheticCandidateRunning
    ) 'An injected candidate failure did not remain visible after exact restoration.'
    Assert-PreflightTestSnapshot $handoffSnapshot $handoffTargets
    Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'injected action failure restore'

    $stopMutationCalls = 0
    $stopRefusal = $null
    try {
        Invoke-CvrIdleStoppedMutation -StopScript { throw 'synthetic stop failure' } -MutationScript { $script:stopMutationCalls++ }
    } catch { $stopRefusal = $_.Exception.GetBaseException().GetType().Name }
    Assert-PreflightTest ($stopRefusal -ceq 'InvalidOperationException' -and $stopMutationCalls -eq 0) 'A failed stopped-state proof reached the dependent mutation.'

    function Invoke-CvrIdleNestedProgressStateFixture {
        $progressState = [ordered]@{ ActionStep = 'not-started'; RestoreStep = 'not-started' }
        $callbackFunctions = Get-CvrIdleCallbackFunctionContext
        $callback = {
            param($restoreProgressState)
            $preimageRestore = {
                param($mutationProgressState)
                Write-Host 'Synthetic preimage stage=restore-preimage-gui-file'
                $mutationProgressState.RestoreStep = 'restore-preimage-gui-file'
                Write-Host 'Synthetic preimage marker-set=restore-preimage-gui-file'
            }.GetNewClosure()
            $stopScript = { return [bool]$true }.GetNewClosure()
            $null = Invoke-CvrIdleStoppedMutation -StopScript $stopScript -MutationScript $preimageRestore -CallbackFunctions $callbackFunctions -MutationArguments @($restoreProgressState)
        }.GetNewClosure()
        $null = Invoke-CvrIdleCallback -Callback $callback -FunctionContext $callbackFunctions -Arguments @($progressState)
        return [string]$progressState.RestoreStep
    }
    $nestedProgressState = Invoke-CvrIdleNestedProgressStateFixture
    Assert-PreflightTest (
        $nestedProgressState -ceq 'restore-preimage-gui-file'
    ) 'Nested stopped-state restoration callback did not update its captured progress marker.'

    $script:stopFailureActionSnapshot = $null
    $script:stopFailureDependentMutationCalls = 0
    $stopFailureArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $stopFailureArguments[$key] = $transactionArguments[$key] }
    $stopFailureArguments.ActionScript = {
        param($context)
        $script:preflightHandoffActionCalls++
        $script:syntheticCandidateRunning = $true
        [IO.File]::WriteAllBytes($guiPath, $candidateGuiBytes)
        Add-PreflightTestAclDrift -Path $guiPath
        $script:stopFailureActionSnapshot = Get-PreflightTestSnapshot -Paths $handoffTargets
        throw 'synthetic candidate failure before rollback stop proof'
    }
    $stopFailureArguments.RestoreScript = {
        param($context, $actionResult)
        $null = Invoke-CvrIdleStoppedMutation -StopScript { throw 'synthetic stop proof failure' } -MutationScript {
            $script:stopFailureDependentMutationCalls++
            & $restoreAction $context $actionResult
        }
    }
    $stopFailure = Invoke-CvrIdlePreflightTargetTransaction @stopFailureArguments
    $stopFailureAfter = Get-PreflightTestSnapshot -Paths $handoffTargets
    $stopFailureStatePreserved = $true
    foreach ($path in $handoffTargets) {
        if ($script:stopFailureActionSnapshot[$path].Sha256 -cne $stopFailureAfter[$path].Sha256 -or
            $script:stopFailureActionSnapshot[$path].Sddl -cne $stopFailureAfter[$path].Sddl) {
            $stopFailureStatePreserved = $false
        }
    }
    Assert-PreflightTest (
        $stopFailure.status -ceq 'RESTORE_FAILED' -and
        $stopFailure.actionErrorType -ceq 'RuntimeException' -and
        $stopFailure.restoreErrorType -ceq 'InvalidOperationException' -and
        $script:stopFailureDependentMutationCalls -eq 0 -and
        $script:syntheticCandidateRunning -and
        $script:stopFailureActionSnapshot[$guiPath].Sha256 -cne $handoffSnapshot[$guiPath].Sha256 -and
        $stopFailureStatePreserved
    ) 'An Action failure with an unproven stop did not fail rollback before its dependent writes.'
    $stopCleanupContext = [PSCustomObject]@{
        Capture = ConvertTo-CvrIdleTransactionCapture -Receipt $operatorCaptureReceipt
        ExpectedPins = $expectedPins
    }
    $null = & $restoreAction $stopCleanupContext $null
    Assert-PreflightTestSnapshot $handoffSnapshot $handoffTargets
    Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'stop-failure fixture cleanup'

    $script:typedStopActionCalls = 0
    $script:typedStopRestoreCalls = 0
    $script:typedStopVerifyCalls = 0
    $script:typedStopActionSnapshot = $null
    $typedStopRestoreMarker = Join-Path $fixtureRoot 'unexpected-typed-stop-restore'
    $typedStopVerifyMarker = Join-Path $fixtureRoot 'unexpected-typed-stop-verify'
    $typedStopArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $typedStopArguments[$key] = $transactionArguments[$key] }
    $typedStopArguments.ActionScript = {
        param($context)
        $script:typedStopActionCalls++
        $script:syntheticCandidateRunning = $true
        [IO.File]::WriteAllBytes($guiPath, $candidateGuiBytes)
        Add-PreflightTestAclDrift -Path $guiPath
        $script:typedStopActionSnapshot = Get-PreflightTestSnapshot -Paths $handoffTargets
        throw ([Stcvrc.CvrNativeProcessException]::new('fixture-server', 'tree-stop-unconfirmed', $false, $false, $false, 0, [long]1))
    }
    $typedStopArguments.RestoreScript = {
        param($context, $actionResult)
        $script:typedStopRestoreCalls++
        [IO.File]::WriteAllText($typedStopRestoreMarker, 'unexpected restore write')
        return 'unexpected-restore'
    }
    $typedStopArguments.VerifyScript = {
        param($context, $restoreResult, $actionResult)
        $script:typedStopVerifyCalls++
        [IO.File]::WriteAllText($typedStopVerifyMarker, 'unexpected verify write')
        return [bool]$true
    }
    $typedStop = Invoke-PreflightTransactionInStageScope -Transaction $typedStopArguments -StagedNetworkLabRoot $networkLabStageRoot
    $typedStopAfter = Get-PreflightTestSnapshot -Paths $handoffTargets
    $typedStopStatePreserved = $true
    foreach ($path in $handoffTargets) {
        if ($script:typedStopActionSnapshot[$path].Sha256 -cne $typedStopAfter[$path].Sha256 -or
            $script:typedStopActionSnapshot[$path].Sddl -cne $typedStopAfter[$path].Sddl) {
            $typedStopStatePreserved = $false
        }
    }
    $typedStopRestoreMarkerExists = Test-Path -LiteralPath $typedStopRestoreMarker
    $typedStopVerifyMarkerExists = Test-Path -LiteralPath $typedStopVerifyMarker
    $typedStopSentinelChanged = (
        $script:typedStopActionSnapshot[$guiPath].Sha256 -cne $handoffSnapshot[$guiPath].Sha256 -and
        $script:typedStopActionSnapshot[$guiPath].Sddl -cne $handoffSnapshot[$guiPath].Sddl
    )
    $typedStopSummary = 'status={0} actionType={1} actionPhase={2} restoreCalls={3} verifyCalls={4} restoreMarker={5} verifyMarker={6} sentinelChanged={7} statePreserved={8}' -f $typedStop.status, $typedStop.actionErrorType, $typedStop.actionFailurePhase, $script:typedStopRestoreCalls, $script:typedStopVerifyCalls, $typedStopRestoreMarkerExists, $typedStopVerifyMarkerExists, $typedStopSentinelChanged, $typedStopStatePreserved
    Write-Host ('Typed process-stop gate fixture: ' + $typedStopSummary)
    try {
        Assert-PreflightTest (
            $typedStop.status -ceq 'RESTORE_FAILED' -and
            $typedStop.actionErrorType -ceq 'CvrNativeProcessException' -and
            $typedStop.actionFailurePhase -ceq 'action' -and
            $typedStop.actionFailureLocation -match '^test_windows_idle_preflight\.ps1:[1-9]\d*$' -and
            $script:typedStopActionCalls -eq 1 -and
            $script:typedStopRestoreCalls -eq 0 -and
            $script:typedStopVerifyCalls -eq 0 -and
            -not $typedStopRestoreMarkerExists -and
            -not $typedStopVerifyMarkerExists -and
            $script:syntheticCandidateRunning -and
            $typedStopSentinelChanged -and
            $typedStopStatePreserved
        ) ('Typed unconfirmed process stop did not suppress dependent restore/verify callbacks: ' + $typedStopSummary)
    } finally {
        $typedStopCleanupContext = [PSCustomObject]@{
            Capture = ConvertTo-CvrIdleTransactionCapture -Receipt $operatorCaptureReceipt
            ExpectedPins = $expectedPins
        }
        $null = & $restoreAction $typedStopCleanupContext $null
        Assert-PreflightTestSnapshot $handoffSnapshot $handoffTargets
        Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'typed stop fixture cleanup'
    }

    $restoreFailureArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $restoreFailureArguments[$key] = $transactionArguments[$key] }
    $restoreFailureArguments.ProgressState = [ordered]@{ ActionStep = 'not-started'; RestoreStep = 'not-started' }
    $restoreFailureArguments.RestoreScript = {
        param($context, $actionResult)
        $script:preflightHandoffRestoreCalls++
        $script:syntheticCandidateRunning = $false
        throw 'RestoreVerificationFailure:idle-service-final:RuntimeException'
    }
    $restoreFailure = Invoke-CvrIdlePreflightTargetTransaction @restoreFailureArguments
    $afterRestoreFailure = Get-PreflightTestSnapshot -Paths $handoffTargets
    $programFilesChanged = $afterRestoreFailure[$programFilesPath].Sha256 -cne $handoffSnapshot[$programFilesPath].Sha256
    Assert-PreflightTest (
        $restoreFailure.status -ceq 'RESTORE_FAILED' -and
        $null -eq $restoreFailure.actionErrorType -and
        $restoreFailure.restoreErrorType -ceq 'RuntimeException' -and
        $restoreFailure.restoreFailurePhase -ceq 'restore' -and
        $restoreFailure.restoreFailureStep -ceq 'restore-callback' -and
        $restoreFailure.restoreFailureSummary -ceq 'idle-service-final:RuntimeException' -and
        $script:preflightHandoffActionCalls -eq 5 -and
        $restoreFailure.restoreFailureLocation -match '^[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$' -and
        @($restoreFailure.restoreFailureFrames).Count -gt 0 -and
        @($restoreFailure.restoreFailureFrames | Where-Object { $_ -match '@test_windows_idle_preflight\.ps1:' }).Count -gt 0 -and
        @($restoreFailure.restoreFailureFrames | Where-Object { $_ -notmatch '^(?:<ScriptBlock>|[A-Za-z][A-Za-z0-9_.-]{0,127})@(?:test_)?windows_[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$' }).Count -eq 0 -and
        $script:preflightHandoffCandidateChecks -eq 2 -and
        $script:preflightHandoffRestoreCalls -eq 5 -and
        -not $script:syntheticCandidateRunning -and
        $programFilesChanged
    ) 'An injected restore exception was not reported as RESTORE_FAILED with the changed preimage visible.'
    $cleanupContext = [PSCustomObject]@{
        Capture = ConvertTo-CvrIdleTransactionCapture -Receipt $operatorCaptureReceipt
        ExpectedPins = $expectedPins
    }
    $null = & $restoreAction $cleanupContext $null
    Assert-PreflightTestSnapshot $handoffSnapshot $handoffTargets
    Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'restore-failure fixture cleanup'

    $verifyFailureArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $verifyFailureArguments[$key] = $transactionArguments[$key] }
    $verifyFailureArguments.VerifyScript = {
        param($context, $restored, $actionResult)
        throw 'synthetic final-state verification failure'
    }
    $verifyFailure = Invoke-CvrIdlePreflightTargetTransaction @verifyFailureArguments
    Assert-PreflightTest (
        $verifyFailure.status -ceq 'RESTORE_FAILED' -and
        $null -eq $verifyFailure.actionErrorType -and
        $verifyFailure.restoreErrorType -ceq 'RuntimeException' -and
        $verifyFailure.restoreFailurePhase -ceq 'verify' -and
        $null -eq $verifyFailure.restoreFailureSummary -and
        $verifyFailure.restoreFailureLocation -match '^[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$' -and
        @($verifyFailure.restoreFailureFrames).Count -gt 0 -and
        @($verifyFailure.restoreFailureFrames | Where-Object { $_ -match '@test_windows_idle_preflight\.ps1:' }).Count -gt 0 -and
        @($verifyFailure.restoreFailureFrames | Where-Object { $_ -notmatch '^(?:<ScriptBlock>|[A-Za-z][A-Za-z0-9_.-]{0,127})@(?:test_)?windows_[A-Za-z0-9_.-]{1,128}\.ps1:[1-9]\d*$' }).Count -eq 0
    ) 'A failed final-state verification was not reported as a verify-phase RESTORE_FAILED.'
    Assert-PreflightTestSnapshot $handoffSnapshot $handoffTargets
    Assert-CvrLegacyState -Expected $legacyFixture.state -Phase 'verify-failure restore'

    function Assert-HandoffRefusalUnchanged([string]$Reason) {

        $current = Get-PreflightTestSnapshot -Paths $handoffTargets
        foreach ($path in $handoffTargets) {
            if ($current[$path].Sha256 -cne $handoffSnapshot[$path].Sha256 -or $current[$path].Sddl -cne $handoffSnapshot[$path].Sddl) {
                throw ('Idle handoff refusal changed a synthetic preimage: ' + $Reason)
            }
        }
        Assert-CvrLegacyState -Expected $legacyFixture.state -Phase ('handoff refusal ' + $Reason)
        if ($script:transactionNegativeActionCalls -ne 0) { throw ('Idle handoff refusal invoked Action: ' + $Reason) }
    }
    $wrongPlanSha = '0' * 64
    if ($wrongPlanSha -ceq [string]$validOperatorResult.planSha256) { $wrongPlanSha = 'f' * 64 }
    $refusal = $null
    $wrongPlanArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $wrongPlanArguments[$key] = $transactionArguments[$key] }
    $wrongPlanArguments.ExpectedPlanSha256 = $wrongPlanSha
    $wrongPlanArguments.ActionScript = { $script:transactionNegativeActionCalls++; 'unexpected' }
    try {
        Invoke-CvrIdlePreflightTargetTransaction @wrongPlanArguments
    } catch { $refusal = $_.Exception.GetType().Name }
    Assert-PreflightTest (-not [string]::IsNullOrEmpty($refusal)) 'Mismatched Plan SHA was not rejected before Action.'
    Assert-HandoffRefusalUnchanged 'plan-sha'

    function Assert-InvalidPreflightHandoff {
        param([string]$Reason, [scriptblock]$Mutate)
        $badPreflightId = [Guid]::NewGuid().ToString('N')
        $badPreflightDirectory = Join-Path $localRoot ('preflight-idle-' + $badPreflightId)
        New-PreflightTestDirectory $badPreflightDirectory
        try {
            $badPreflightPath = Join-Path $badPreflightDirectory 'result.json'
            $badPreflightRecord = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($operatorPreflightReceiptPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
            $badPreflightRecord.receiptId = $badPreflightId
            & $Mutate $badPreflightRecord
            Write-PreflightTestFile -Path $badPreflightPath -Bytes ([Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $badPreflightRecord -Depth 5 -Compress))) -Protected
            $refusal = $null
            $badPreflightArguments = @{}
            foreach ($key in $transactionArguments.Keys) { $badPreflightArguments[$key] = $transactionArguments[$key] }
            $badPreflightArguments.PreflightReceiptPath = $badPreflightPath
            $badPreflightArguments.ActionScript = { $script:transactionNegativeActionCalls++; 'unexpected' }
            try {
                Invoke-CvrIdlePreflightTargetTransaction @badPreflightArguments
            } catch { $refusal = $_.Exception.GetType().Name }
            Assert-PreflightTest ($refusal -and $script:transactionNegativeActionCalls -eq 0) ('Malformed Preflight receipt reached Action: ' + $Reason)
            Assert-HandoffRefusalUnchanged $Reason
        } finally {
            if (Test-Path -LiteralPath $badPreflightDirectory) { Remove-Item -LiteralPath $badPreflightDirectory -Recurse -Force -ErrorAction Stop }
            Assert-PreflightTest (-not (Test-Path -LiteralPath $badPreflightDirectory)) 'Handoff refusal fixture cleanup failed.'
        }
    }
    Assert-InvalidPreflightHandoff 'preflight-fail' {
        param($record)
        $record.result = 'FAIL'
        $record.exitCode = 1
        $record.childExitCode = 1
    }
    Assert-InvalidPreflightHandoff 'preflight-schema-missing' {
        param($record)
        $null = $record.PSObject.Properties.Remove('schemaVersion')
    }
    Assert-InvalidPreflightHandoff 'preflight-schema-version' {
        param($record)
        $record.schemaVersion = 2
    }
    Assert-InvalidPreflightHandoff 'preflight-schema-type' {
        param($record)
        $record.schemaVersion = '1'
    }
    Assert-InvalidPreflightHandoff 'preflight-exit-missing' {
        param($record)
        $null = $record.PSObject.Properties.Remove('exitCode')
    }
    Assert-InvalidPreflightHandoff 'preflight-exit-type' {
        param($record)
        $record.exitCode = '0'
    }
    Assert-InvalidPreflightHandoff 'preflight-child-exit-missing' {
        param($record)
        $null = $record.PSObject.Properties.Remove('childExitCode')
    }
    Assert-InvalidPreflightHandoff 'preflight-child-exit-type' {
        param($record)
        $record.childExitCode = '0'
    }

    $driftObservation = {
        param($freshCapture)
        $changed = [ordered]@{}
        foreach ($key in $freshCapture.idleObservation.Keys) { $changed[$key] = $freshCapture.idleObservation[$key] }
        $changed.OwnedCoreProcessIds = [int[]]@(8199)
        return [PSCustomObject]@{
            SampledAtUtc = [DateTime]::UtcNow
            Observation = $changed
            Observer = $freshCapture.rollbackState.observer
        }
    }
    $refusal = $null
    $driftArguments = @{}
    foreach ($key in $transactionArguments.Keys) { $driftArguments[$key] = $transactionArguments[$key] }
    $driftArguments.RefreshObservationScript = $driftObservation
    $driftArguments.ActionScript = { $script:transactionNegativeActionCalls++; 'unexpected' }
    try {
        Invoke-CvrIdlePreflightTargetTransaction @driftArguments
    } catch { $refusal = $_.Exception.GetType().Name }
    Assert-PreflightTest (-not [string]::IsNullOrEmpty($refusal)) 'Drifted fresh owner-scoped observation was not rejected before Action.'
    Assert-HandoffRefusalUnchanged 'fresh-observation-drift'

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

    foreach ($coreReadCase in @(
        [PSCustomObject]@{ Name='program-files-core'; Path=$programFilesPath; FailureCause='pin-read-program-files-core-IOException-0x80070020' },
        [PSCustomObject]@{ Name='service-core'; Path=$serviceCorePath; FailureCause='pin-read-service-core-IOException-0x80070020' },
        [PSCustomObject]@{ Name='gui-preimage'; Path=$guiPath; FailureCause='file-preimage-source-read-0x80070020' }
    )) {
        $readLock = [IO.File]::Open($coreReadCase.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try {
            $before = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
            $invocation = Invoke-CaptureOperatorScenario -Name ($coreReadCase.Name + '-read-lock') -Scenario (New-CaptureOperatorScenario)
            $after = Get-CaptureOperatorOutputCounts -LocalRoot $localRoot
        } finally {
            $readLock.Dispose()
        }
        Assert-CaptureOperatorNoOutput -Before $before -After $after -Reason ($coreReadCase.Name + '-read-lock')
        $expectedReason = if ($coreReadCase.Name -ceq 'gui-preimage') { 'rollback-state' } else { 'unknown-pin-drift' }
        Assert-CaptureOperatorResponse -Invocation $invocation -ExpectedStatus 'INCOMPLETE' -ExpectedReason $expectedReason -StageRoot $stageRoot -RequestPath $seedPath -TargetIdentity $targetIdentity -ServiceImagePath $pinPaths.serviceExe258 -OwnerSid $seedRequest.Observer.ExpectedOwnerSid
        $expectedCause = [string]$coreReadCase.FailureCause
        $failureSummary = Get-CvrIdleOperatorFailureSummary -Child $invocation
        $documentCause = 'unknown'
        if ($invocation.Document -and [string]$invocation.Document.failureCause -ceq $expectedCause) { $documentCause = $expectedCause }
        $observedCause = 'missing'
        if ($invocation.Document) {
            $candidateCause = [string]$invocation.Document.failureCause
            if ($candidateCause -cmatch '^(?:pin-read-(?:program-files|service)-core-[A-Za-z][A-Za-z0-9]{0,63}-0x[0-9a-fA-F]{8}|file-preimage-source-read-0x[0-9a-fA-F]{8})$') {
                $observedCause = $candidateCause
            } elseif (-not [string]::IsNullOrEmpty($candidateCause)) {
                $observedCause = 'noncanonical'
            }
        }
        $summaryCause = 'unknown'
        if ($failureSummary.Contains('failureCause=' + $expectedCause)) { $summaryCause = $expectedCause }
        Assert-PreflightTest ($documentCause -ceq $expectedCause -and $summaryCause -ceq $expectedCause) ('A locked ' + $coreReadCase.Name + ' did not retain its safe file-read category. observedCause=' + $observedCause + ' documentCause=' + $documentCause + ' summaryCause=' + $summaryCause + '.')
        if ($coreReadCase.Name -ceq 'gui-preimage') {
            $guiFailure = $invocation.Document
            $guiStage = if ($guiFailure -and [string]$guiFailure.failureStage -match '^[a-z][a-z0-9-]{0,63}$') { [string]$guiFailure.failureStage } else { 'missing' }
            $guiType = if ($guiFailure -and [string]$guiFailure.failureType -match '^[A-Za-z][A-Za-z0-9]{0,63}$') { [string]$guiFailure.failureType } else { 'missing' }
            Assert-PreflightTest (
                $guiFailure -and
                $guiFailure.failureStage -ceq 'rollback-gui-preimage' -and
                $guiFailure.failureType -ceq 'IOException' -and
                $failureSummary.Contains('failureType=IOException') -and
                -not $invocation.StdOut.Contains($guiPath) -and
                -not $invocation.StdErr.Contains($guiPath)
            ) ('GUI preimage lock outcome must expose a safe stage/type and redact its path. stage=' + $guiStage + ' type=' + $guiType + '.')
        }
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

    $writerRequest.Capture.capturedAtUtc = [DateTime]::UtcNow.ToString('o')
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
        $manifestPath, $programFilesPath, $serviceCorePath, $guiPath, $serviceExePath,
        $programFilesBackup.backup, $serviceBackup.backup
    ) + @($legacyFixture.state.files | Where-Object { $_.present } | ForEach-Object { $_.path }) +
        @($pinPaths.Values) + @($captureResult.ReceiptPath, $plan.PlanPath)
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

    $reparseAppData = Join-Path $fixtureRoot 'reparse-appdata'
    $outsideAppData = Join-Path $fixtureRoot 'outside-appdata'
    New-PreflightTestDirectory $reparseAppData
    New-PreflightTestDirectory $outsideAppData
    $reparseWindowStateRoot = Join-Path $reparseAppData 'io.github.clash-verge-rev.clash-verge-rev'
    $sentinelPath = Join-Path $outsideAppData 'window-state.json'
    Write-PreflightTestFile -Path $sentinelPath -Bytes ([byte[]]@(77, 78, 79, 80))
    $sentinelBefore = Get-PreflightTestSnapshot -Paths @($sentinelPath)
    $junctionCreated = $false
    try {
        $null = & $env:ComSpec /d /c ('mklink /J "{0}" "{1}"' -f $reparseWindowStateRoot, $outsideAppData) 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $reparseWindowStateRoot)) {
            throw 'Could not create the synthetic AppData junction.'
        }
        $junctionCreated = $true
        $env:APPDATA = $reparseAppData

        $readRefusal = $null
        try { $null = Get-CvrLegacyState } catch { $readRefusal = $_.Exception.GetType().Name }
        Assert-PreflightTest (-not [string]::IsNullOrEmpty($readRefusal)) 'Legacy Capture read accepted an AppData reparse path.'
        Assert-PreflightTestSnapshot $sentinelBefore @($sentinelPath)

        $script:reparseActionCalls = 0
        $reparseArguments = @{}
        foreach ($key in $transactionArguments.Keys) { $reparseArguments[$key] = $transactionArguments[$key] }
        $reparseArguments.ActionScript = { $script:reparseActionCalls++; 'unexpected' }
        $handoffRefusal = $null
        try {
            Invoke-CvrIdlePreflightTargetTransaction @reparseArguments
        } catch { $handoffRefusal = $_.Exception.GetType().Name }
        Assert-PreflightTest ($handoffRefusal -and $script:reparseActionCalls -eq 0) 'Reparse drift reached candidate Action.'
        Assert-PreflightTestSnapshot $sentinelBefore @($sentinelPath)

        $unsafeRestoreState = [PSCustomObject]@{
            files = @(
                [PSCustomObject]@{ path=(Join-Path $reparseWindowStateRoot 'window-state.json'); present=$false; bytes=$null; sddl=$null },
                [PSCustomObject]@{ path=(Join-Path $reparseWindowStateRoot '.window-state.json'); present=$false; bytes=$null; sddl=$null }
            )
            registry = @()
        }
        $restoreRefusal = $null
        try {
            Restore-CvrLegacyState -State $unsafeRestoreState
        } catch { $restoreRefusal = [string]$_.Exception.Message }
        $restoreDiagnosticPattern = '^CVR preimage rollback was incomplete: window-state\[0\]:path-check:RuntimeException:0x80131501\.$'
        Assert-PreflightTest ($restoreRefusal -cmatch $restoreDiagnosticPattern) 'Legacy restore did not report only indexed path-validation diagnostics.'
        Assert-PreflightTestSnapshot $sentinelBefore @($sentinelPath)

        $invalidShapeState = [PSCustomObject]@{ files=@(); registry=@() }
        $shapeRefusal = $null
        try { Restore-CvrLegacyState -State $invalidShapeState }
        catch { $shapeRefusal = [string]$_.Exception.Message }
        $shapeDiagnosticPattern = '^CVR preimage rollback was incomplete: legacy-state:shape-check:RuntimeException:0x80131501\.$'
        $shapeDiagnosticFailures = [Collections.Generic.List[string]]::new()
        if ($shapeRefusal -cnotmatch $shapeDiagnosticPattern) { $shapeDiagnosticFailures.Add('state-shape') }
        elseif ((Get-CvrIdleLegacyRestoreDiagnosticDetails -Message $shapeRefusal) -cne 'legacy-state:shape-check:RuntimeException:0x80131501') {
            $shapeDiagnosticFailures.Add('state-shape-parser')
        }
        Assert-PreflightTestSnapshot $sentinelBefore @($sentinelPath)

        $wrongPathRestoreState = [PSCustomObject]@{
            files = @(
                [PSCustomObject]@{ path=(Join-Path $fixtureRoot 'wrong-window-state.json'); present=$false; bytes=$null; sddl=$null },
                [PSCustomObject]@{ path=(Join-Path $reparseWindowStateRoot '.window-state.json'); present=$false; bytes=$null; sddl=$null }
            )
            registry = @()
        }
        $identityRefusal = $null
        try { Restore-CvrLegacyState -State $wrongPathRestoreState }
        catch { $identityRefusal = [string]$_.Exception.Message }
        $identityDiagnosticPattern = '^CVR preimage rollback was incomplete: window-state\[0\]:path-identity:RuntimeException:0x80131501\.$'
        if ($identityRefusal -cnotmatch $identityDiagnosticPattern) { $shapeDiagnosticFailures.Add('path-identity') }
        elseif ((Get-CvrIdleLegacyRestoreDiagnosticDetails -Message $identityRefusal) -cne 'window-state[0]:path-identity:RuntimeException:0x80131501') {
            $shapeDiagnosticFailures.Add('path-identity-parser')
        }
        Assert-PreflightTest ($shapeDiagnosticFailures.Count -eq 0) ('Legacy restore diagnostics were not bounded: ' + [string]::Join('; ', $shapeDiagnosticFailures.ToArray()))
        Assert-PreflightTestSnapshot $sentinelBefore @($sentinelPath)

        $missingLeafRefusal = $null
        try { $null = Assert-CvrLegacyStatePath -Path (Join-Path $reparseWindowStateRoot '.window-state.json') }
        catch { $missingLeafRefusal = $_.Exception.GetType().Name }
        Assert-PreflightTest (-not [string]::IsNullOrEmpty($missingLeafRefusal)) 'Legacy path guard missed reparse ancestors for an absent leaf.'
        Assert-PreflightTestSnapshot $sentinelBefore @($sentinelPath)
    } finally {
        $env:APPDATA = Join-Path $fixtureRoot 'appdata'
        if ($junctionCreated) { [IO.Directory]::Delete($reparseWindowStateRoot, $false) }
    }

    $runtimeGlobalNames = @(
        'allowedInstallDirs','uninstallRelative','productRelative','serviceData','installDirectory','coreSha',
        'idleTargetRuntime','installerPaths','nativeFailures','nativeIntervals','phaseBoundaries',
        'overlayIntervals','legacyStateFixture','approvedCoreHelperInputs','cvrRuntimeMutationBlocked'
    )
    $runtimeGlobalSnapshot = @{}
    foreach ($name in $runtimeGlobalNames) {
        $variable = Get-Variable -Name $name -Scope Script -ErrorAction SilentlyContinue
        if ($null -ne $variable) {
            $runtimeGlobalSnapshot[$name] = [PSCustomObject]@{ Exists=$true; Value=$variable.Value }
        } else {
            $runtimeGlobalSnapshot[$name] = [PSCustomObject]@{ Exists=$false; Value=$null }
        }
    }
    $runtimeOriginalProgramFiles = $env:ProgramFiles
    $runtimeOriginalProgramData = $env:ProgramData
    $normalJob = $null
    $timeoutJob = $null
    $unownedServiceJob = $null
    try {
        $runtimeProgramFilesRoot = Join-Path $fixtureRoot 'runtime-program-files'
        $runtimeInstallDirectory = Join-Path $runtimeProgramFilesRoot 'Clash Verge'
        $runtimeProgramDataRoot = Join-Path $fixtureRoot 'runtime-program-data'
        $unownedServiceDirectory = Join-Path $fixtureRoot 'unowned-service'
        foreach ($path in @($runtimeProgramFilesRoot,$runtimeInstallDirectory,$runtimeProgramDataRoot,$unownedServiceDirectory)) {
            New-PreflightTestDirectory $path
        }
        $env:ProgramFiles = $runtimeProgramFilesRoot
        $env:ProgramData = $runtimeProgramDataRoot
        $runtimeCapture = ConvertTo-CvrIdleTransactionCapture -Receipt $operatorCaptureReceipt
        $runtimeCapture.installDirectory = $runtimeInstallDirectory
        $runtimeContext = [PSCustomObject]@{
            Capture = $runtimeCapture
            ExpectedPins = $expectedPins
            StageRoot = $stageRoot
            SourceManifestSha256 = $manifestSha256
        }
        $null = Initialize-CvrIdleTargetRuntime -Context $runtimeContext -ExpectedCandidateGuiSha256 $expectedCandidateGuiSha256 -ExpectedCandidateServiceExeSha256 $expectedCandidateServiceSha256 -NativeFailures ([Collections.Generic.List[string]]::new()) -NativeIntervals ([Collections.Generic.List[object]]::new()) -PhaseBoundaries ([Collections.Generic.List[object]]::new())
        Assert-NoService
        $cleanRuntimeStop = Stop-CvrRunnerRuntime
        Assert-PreflightTest ($cleanRuntimeStop -ceq $true -and -not $script:cvrRuntimeMutationBlocked) 'An empty verified runtime did not complete its stop proof.'

        $normalArguments = [string[]]@('-NoLogo','-NoProfile','-NonInteractive','-Command','exit 0')
        $normalJob = [Stcvrc.CvrJobProcess]::Start(
            $runtimeProbePowerShellPath,
            $normalArguments,
            [IO.Path]::GetDirectoryName($runtimeProbePowerShellPath)
        )
        $normalResult = $normalJob.WaitForTree(15000)
        Assert-PreflightTest (
            -not $normalResult.TimedOut -and $normalResult.TreeStopped -and $normalResult.RootExited -and
            [uint32]$normalResult.ActiveProcesses -eq 0 -and $normalResult.HasExitCode -and
            [int]$normalResult.ExitCode -eq 0 -and [string]$normalResult.FailureReason -ceq 'none'
        ) 'A bounded Job Object process that exited normally did not prove root and tree completion.'
        $normalJob.Dispose()
        $normalJob = $null

        $childScript = 'Start-Sleep -Seconds 60'
        $childEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
        $quotedRuntimePowerShell = "'" + $runtimeProbePowerShellPath.Replace("'","''") + "'"
        $parentScript = '$childArguments=@(''-NoLogo'',''-NoProfile'',''-NonInteractive'',''-EncodedCommand'',''' +
            $childEncoded + ''');$null=Start-Process -FilePath ' + $quotedRuntimePowerShell +
            ' -ArgumentList $childArguments -WindowStyle Hidden;Start-Sleep -Seconds 60'
        $parentEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($parentScript))
        $timeoutArguments = [string[]]@('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$parentEncoded)
        $timeoutJob = [Stcvrc.CvrJobProcess]::Start(
            $runtimeProbePowerShellPath,
            $timeoutArguments,
            [IO.Path]::GetDirectoryName($runtimeProbePowerShellPath)
        )
        $childObserved = $false
        $childDeadline = [DateTime]::UtcNow.AddSeconds(15)
        while ([DateTime]::UtcNow -lt $childDeadline) {
            if ($timeoutJob.ActiveProcessCount -ge [uint32]2) { $childObserved = $true; break }
            if ($timeoutJob.RootHasExited) { break }
            Start-Sleep -Milliseconds 50
        }
        $rootWasRunning = -not $timeoutJob.RootHasExited
        $timeoutResult = $timeoutJob.WaitForTree(1000)
        Assert-PreflightTest (
            $childObserved -and $rootWasRunning -and $timeoutResult.TimedOut -and
            $timeoutResult.TreeStopped -and $timeoutResult.RootExited -and
            [uint32]$timeoutResult.ActiveProcesses -eq 0 -and
            [string]$timeoutResult.FailureReason -ceq 'none'
        ) 'Forced timeout did not stop and verify both the suspended-root job and its spawned child.'
        $timeoutJob.Dispose()
        $timeoutJob = $null

        $unownedServicePath = Join-Path $unownedServiceDirectory 'clash-verge-service.exe'
        [IO.File]::Copy($runtimeProbePowerShellPath,$unownedServicePath,$true)
        $powershellConfigPath = $runtimeProbePowerShellPath + '.config'
        if (Test-Path -LiteralPath $powershellConfigPath -PathType Leaf) {
            [IO.File]::Copy($powershellConfigPath,$unownedServicePath + '.config',$true)
        }
        $unownedArguments = [string[]]@('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60')
        $unownedServiceJob = [Stcvrc.CvrJobProcess]::Start(
            $unownedServicePath,
            $unownedArguments,
            $unownedServiceDirectory
        )
        $unownedObserved = $false
        $unownedDeadline = [DateTime]::UtcNow.AddSeconds(10)
        while ([DateTime]::UtcNow -lt $unownedDeadline) {
            $unownedRows = @(Get-CvrRuntimeProcessSnapshot | Where-Object {
                [int]$_.ProcessId -eq [int]$unownedServiceJob.RootProcessId -and
                [string]$_.Name -ieq 'clash-verge-service.exe' -and
                [string]$_.ExecutablePath -ieq $unownedServicePath
            })
            if ($unownedRows.Count -eq 1) { $unownedObserved = $true; break }
            if ($unownedServiceJob.RootHasExited) { break }
            Start-Sleep -Milliseconds 50
        }
        Assert-PreflightTest $unownedObserved 'Synthetic orphan service image did not appear under its deliberately unowned path.'
        $unownedStopEvidence = [PSCustomObject]@{ RefusalCause='unknown'; MutationCalls=0 }
        $unownedStopScript = {
            try { $null = Stop-CvrRunnerRuntime }
            catch {
                $stopError = $_.Exception.GetBaseException()
                $unownedStopEvidence.RefusalCause = [string]$stopError.Message
                throw
            }
        }.GetNewClosure()
        $unownedMutationScript = {
            $unownedStopEvidence.MutationCalls++
            return [bool]$true
        }.GetNewClosure()
        $unownedStopFailureType = $null
        try {
            $null = Invoke-CvrIdleStoppedMutation -StopScript $unownedStopScript -MutationScript $unownedMutationScript -CallbackFunctions (Get-CvrIdleCallbackFunctionContext)
        } catch { $unownedStopFailureType = $_.Exception.GetBaseException().GetType().Name }
        $unownedTypeExpected = $unownedStopFailureType -ceq 'InvalidOperationException'
        $unownedReasonExpected = $unownedStopEvidence.RefusalCause -ceq 'An orphan CVR service executable exists without a matching SCM service.'
        $unownedWritesZero = $unownedStopEvidence.MutationCalls -eq 0
        $unownedLatchSet = $script:cvrRuntimeMutationBlocked -ceq $true
        $unownedRootAlive = -not $unownedServiceJob.RootHasExited
        $unownedTreeNotStopped = -not $unownedServiceJob.TreeStopped
        Write-Host ('idle-preflight-fixture: orphan-stop typeExpected={0} reasonExpected={1} writesZero={2} latchSet={3} rootAlive={4} treeNotStopped={5}' -f $unownedTypeExpected,$unownedReasonExpected,$unownedWritesZero,$unownedLatchSet,$unownedRootAlive,$unownedTreeNotStopped)
        Assert-PreflightTest (
            $unownedTypeExpected -and $unownedReasonExpected -and $unownedWritesZero -and
            $unownedLatchSet -and $unownedRootAlive -and $unownedTreeNotStopped
        ) 'An unowned service process was not refused before dependent mutation with stop-unconfirmed latched.'
        $mutationBlocked = $false
        try { Assert-CvrRuntimeMutationAllowed }
        catch { $mutationBlocked = ($_.Exception.GetBaseException().GetType().Name -ceq 'RuntimeException') }
        Assert-PreflightTest $mutationBlocked 'Unconfirmed runtime process stop did not block subsequent target writes.'

        $orphanCleanup = $unownedServiceJob.TerminateAndWait()
        Assert-PreflightTest ($orphanCleanup.TreeStopped -and $unownedServiceJob.RootHasExited -and $unownedServiceJob.ActiveProcessCount -eq 0) 'Synthetic orphan service cleanup was not proven.'
        $unownedServiceJob.Dispose()
        $unownedServiceJob = $null

        $blockedCoreTarget = Join-Path $runtimeInstallDirectory 'verge-mihomo.exe'
        $blockedGuiTarget = Join-Path $runtimeInstallDirectory 'clash-verge.exe'
        Write-PreflightTestFile -Path $blockedCoreTarget -Bytes ([byte[]]@(44,55,66)) -Protected
        Write-PreflightTestFile -Path $blockedGuiTarget -Bytes $candidateGuiBytes -Protected
        $blockedMutationSnapshot = Get-PreflightTestSnapshot -Paths @($programFilesPath,$serviceCorePath,$blockedCoreTarget,$blockedGuiTarget)
        $blockedEntryFailures = [Collections.Generic.List[string]]::new()
        $blockedEntryMessages = [Collections.Generic.List[string]]::new()
        try { Install-CandidateCore -InstallDirectory $runtimeInstallDirectory -Phase 'synthetic-latch-check' -HelperVersion '2.5.10' -CorePath ([string]$runtimeCapture.pinnedFiles.candidateCore) -ExpectedSha256 ([string]$expectedPins.candidateCore) }
        catch {
            $blockedError = $_.Exception.GetBaseException()
            $blockedEntryFailures.Add('candidate-core:' + $blockedError.GetType().Name)
            $blockedEntryMessages.Add([string]$blockedError.Message)
        }
        try { Restore-CvrCorePairPreimage -Preimage $runtimeCapture.corePair -HelperVersion '2.5.8' }
        catch {
            $blockedError = $_.Exception.GetBaseException()
            $blockedEntryFailures.Add('core-restore:' + $blockedError.GetType().Name)
            $blockedEntryMessages.Add([string]$blockedError.Message)
        }
        try { Invoke-CvrInstallerAction -Version '2.5.10' -Arguments @('/S','/P','/UPDATE','/NS') }
        catch {
            $blockedError = $_.Exception.GetBaseException()
            $blockedEntryFailures.Add('installer:' + $blockedError.GetType().Name)
            $blockedEntryMessages.Add([string]$blockedError.Message)
        }
        try { Invoke-CvrOverlayReinstallAction -InstallDirectory $runtimeInstallDirectory }
        catch {
            $blockedError = $_.Exception.GetBaseException()
            $blockedEntryFailures.Add('overlay:' + $blockedError.GetType().Name)
            $blockedEntryMessages.Add([string]$blockedError.Message)
        }
        try { Install-CvrIdleService -Version '2.5.8' -InstallDirectory $runtimeInstallDirectory -ProgramFilesEntry $runtimeCapture.corePair.programFiles -CoreEntry $runtimeCapture.corePair.service -CoreShouldBeRunning $false }
        catch {
            $blockedError = $_.Exception.GetBaseException()
            $blockedEntryFailures.Add('idle-service:' + $blockedError.GetType().Name)
            $blockedEntryMessages.Add([string]$blockedError.Message)
        }
        $blockedMutationAfter = Get-PreflightTestSnapshot -Paths @($programFilesPath,$serviceCorePath,$blockedCoreTarget,$blockedGuiTarget)
        $blockedMutationUnchanged = $true
        foreach ($path in @($programFilesPath,$serviceCorePath,$blockedCoreTarget,$blockedGuiTarget)) {
            if ($blockedMutationSnapshot[$path].Sha256 -cne $blockedMutationAfter[$path].Sha256 -or
                $blockedMutationSnapshot[$path].Sddl -cne $blockedMutationAfter[$path].Sddl) { $blockedMutationUnchanged = $false }
        }
        Assert-PreflightTest (
            $blockedEntryFailures.Count -eq 5 -and
            @($blockedEntryFailures | Where-Object { $_ -notmatch '^(?:candidate-core|core-restore|installer|overlay|idle-service):RuntimeException$' }).Count -eq 0 -and
            @($blockedEntryMessages | Where-Object { $_ -cne 'CVR runtime mutation is blocked because process stop was not proven.' }).Count -eq 0 -and
            $blockedMutationUnchanged
        ) 'An action or rollback entry failed to honor the unconfirmed-stop latch before its first target write or launch.'
        $legacyGuardFixture = $legacyFixture
        $legacyGuardFixtureBefore = $script:legacyStateFixture
        $legacyGuardLatchBefore = $script:cvrRuntimeMutationBlocked
        $legacyMutationVariableBefore = Get-Variable -Name legacyRollbackMutation -Scope Script -ErrorAction SilentlyContinue
        $legacyEvidenceVariableBefore = Get-Variable -Name legacyRollbackEvidence -Scope Script -ErrorAction SilentlyContinue
        try {
            if (-not $legacyGuardFixture) { throw 'Existing synthetic legacy fixture is unavailable.' }
            $script:cvrRuntimeMutationBlocked = $false
            $script:legacyStateFixture = $legacyGuardFixture
            $script:legacyRollbackEvidence = [PSCustomObject]@{
                MutationCalls = 0
                BytesChanged = $false
                AclChanged = $false
                RunChanged = $false
                ChangedState = $null
            }
            $script:legacyRollbackMutation = {
                $evidence = $script:legacyRollbackEvidence
                $evidence.MutationCalls = [int]$evidence.MutationCalls + 1
                $mutationOrdinal = [int]$evidence.MutationCalls
                foreach ($entry in @($script:legacyStateFixture.state.files)) {
                    $text = '{"fixture":"' + [string]$script:legacyStateFixture.fixtureId + '","mutation":' + [string]$mutationOrdinal + '}' + [Environment]::NewLine
                    [IO.File]::WriteAllBytes([string]$entry.path, [Text.UTF8Encoding]::new($false).GetBytes($text))
                    Add-PreflightTestAclDrift -Path ([string]$entry.path)
                }
                foreach ($entry in @($script:legacyStateFixture.state.registry)) {
                    $changedData = 'STCVRC-fixture-changed-{0}-{1}-{2}-{3}' -f [string]$script:legacyStateFixture.fixtureId, [string]$mutationOrdinal, [string]$entry.hive, [string]$entry.name
                    Set-CvrLegacyRunValue -Hive ([string]$entry.hive) -Name ([string]$entry.name) -Kind ([string]$entry.kind) -Data $changedData
                }
                $changedState = Get-CvrLegacyState
                $fileBytesChanged = $true
                $fileAclChanged = $true
                for ($index = 0; $index -lt $script:legacyStateFixture.state.files.Count; $index++) {
                    $before = $script:legacyStateFixture.state.files[$index]
                    $after = $changedState.files[$index]
                    if (-not $after.present -or $after.bytes -ceq $before.bytes) { $fileBytesChanged = $false }
                    if (-not $after.present -or $after.sddl -ceq $before.sddl) { $fileAclChanged = $false }
                }
                $runValuesChanged = $true
                for ($index = 0; $index -lt $script:legacyStateFixture.state.registry.Count; $index++) {
                    $before = $script:legacyStateFixture.state.registry[$index]
                    $after = $changedState.registry[$index]
                    if (-not $after.present -or $after.data -ceq $before.data) { $runValuesChanged = $false }
                }
                $evidence.BytesChanged = $fileBytesChanged
                $evidence.AclChanged = $fileAclChanged
                $evidence.RunChanged = $runValuesChanged
                $evidence.ChangedState = $changedState
                if (-not $fileBytesChanged -or -not $fileAclChanged -or -not $runValuesChanged) {
                    throw 'Synthetic legacy transaction did not change both files, ACLs, and Run values.'
                }
            }

            $ordinaryFailureText = $null
            $ordinaryReturned = $false
            $ordinaryReturnCount = 0
            try {
                $ordinaryOutput = @(Invoke-CvrStateTransaction -Phase 'synthetic legacy transaction' -HelperVersion '2.5.8' -InstallDirectory '' -Action {
                    & $script:legacyRollbackMutation
                    throw 'synthetic action failure after legacy state mutation'
                })
                $ordinaryReturned = $true
                $ordinaryReturnCount = $ordinaryOutput.Count
            } catch {
                $ordinaryFailureText = [string]$_.Exception.Message
            }
            $ordinaryEvidence = $script:legacyRollbackEvidence
            $ordinaryActionError = $ordinaryFailureText -ceq 'CVR synthetic legacy transaction failed after its preimages were restored: synthetic action failure after legacy state mutation'
            $ordinaryRestoreError = $ordinaryFailureText -like 'CVR synthetic legacy transaction rollback failed;*'
            $ordinaryMutatorReached = [int]$ordinaryEvidence.MutationCalls -eq 1
            $ordinaryExactPreimage = $false
            try {
                Assert-CvrLegacyState -Expected $legacyGuardFixture.state -Phase 'ordinary synthetic legacy rollback'
                $ordinaryExactPreimage = $true
            } catch {}

            $script:cvrRuntimeMutationBlocked = $false
            $script:legacyRollbackEvidence = [PSCustomObject]@{
                MutationCalls = 0
                BytesChanged = $false
                AclChanged = $false
                RunChanged = $false
                ChangedState = $null
            }
            $blockedFailureText = $null
            $blockedReturned = $false
            $blockedReturnCount = 0
            try {
                $blockedOutput = @(Invoke-CvrStateTransaction -Phase 'synthetic legacy transaction' -HelperVersion '2.5.8' -InstallDirectory '' -Action {
                    & $script:legacyRollbackMutation
                    Set-CvrRuntimeStopUnconfirmed
                    throw 'synthetic action failure after legacy state mutation'
                })
                $blockedReturned = $true
                $blockedReturnCount = $blockedOutput.Count
            } catch {
                $blockedFailureText = [string]$_.Exception.Message
            }
            $blockedEvidence = $script:legacyRollbackEvidence
            $blockedActionError = $blockedFailureText -like '*synthetic action failure after legacy state mutation*'
            $blockedRestoreError = $blockedFailureText -like 'CVR synthetic legacy transaction rollback failed;*'
            $blockedLatchReason = $blockedFailureText -like '*CVR runtime mutation is blocked because process stop was not proven.*'
            $blockedMutatorReached = [int]$blockedEvidence.MutationCalls -eq 1
            $blockedLatchSet = $script:cvrRuntimeMutationBlocked -ceq $true
            $blockedStatePreserved = $false
            try {
                Assert-CvrLegacyState -Expected $blockedEvidence.ChangedState -Phase 'blocked legacy rollback preservation'
                $blockedStatePreserved = $true
            } catch {}

            Write-Output ('idle-preflight-fixture: legacy ordinary returned={0} count={1} actionError={2} restoreError={3} mutator={4} bytesChanged={5} aclChanged={6} runChanged={7} exactPreimage={8}; blocked returned={9} count={10} actionError={11} restoreError={12} latchReason={13} mutator={14} bytesChanged={15} aclChanged={16} runChanged={17} latchSet={18} changedStatePreserved={19}' -f
                $ordinaryReturned,$ordinaryReturnCount,$ordinaryActionError,$ordinaryRestoreError,$ordinaryMutatorReached,$ordinaryEvidence.BytesChanged,$ordinaryEvidence.AclChanged,$ordinaryEvidence.RunChanged,$ordinaryExactPreimage,
                $blockedReturned,$blockedReturnCount,$blockedActionError,$blockedRestoreError,$blockedLatchReason,$blockedMutatorReached,$blockedEvidence.BytesChanged,$blockedEvidence.AclChanged,$blockedEvidence.RunChanged,$blockedLatchSet,$blockedStatePreserved)

            Assert-PreflightTest (
                -not $ordinaryReturned -and $ordinaryReturnCount -eq 0 -and $ordinaryActionError -and -not $ordinaryRestoreError -and
                $ordinaryMutatorReached -and $ordinaryEvidence.BytesChanged -and $ordinaryEvidence.AclChanged -and $ordinaryEvidence.RunChanged -and $ordinaryExactPreimage -and
                -not $blockedReturned -and $blockedReturnCount -eq 0 -and $blockedActionError -and $blockedRestoreError -and $blockedLatchReason -and
                $blockedMutatorReached -and $blockedEvidence.BytesChanged -and $blockedEvidence.AclChanged -and $blockedEvidence.RunChanged -and
                $blockedLatchSet -and $blockedStatePreserved
            ) 'Legacy transaction did not restore after action failure or refuse rollback after an unconfirmed runtime stop.'
            Write-Output 'idle-preflight-fixture: ordinary-and-stop-unconfirmed-legacy-rollback-passed'
        } finally {
            $script:cvrRuntimeMutationBlocked = $false
            $legacyCleanupFailed = $false
            if ($legacyGuardFixture) {
                try {
                    Restore-CvrLegacyState -State $legacyGuardFixture.state
                    Assert-CvrLegacyState -Expected $legacyGuardFixture.state -Phase 'nested synthetic legacy transaction cleanup'
                } catch { $legacyCleanupFailed = $true }
            }
            $script:legacyStateFixture = $legacyGuardFixtureBefore
            if ($legacyMutationVariableBefore) {
                Set-Variable -Name legacyRollbackMutation -Scope Script -Value $legacyMutationVariableBefore.Value
            } else {
                Remove-Variable -Name legacyRollbackMutation -Scope Script -ErrorAction SilentlyContinue
            }
            if ($legacyEvidenceVariableBefore) {
                Set-Variable -Name legacyRollbackEvidence -Scope Script -Value $legacyEvidenceVariableBefore.Value
            } else {
                Remove-Variable -Name legacyRollbackEvidence -Scope Script -ErrorAction SilentlyContinue
            }
            $script:cvrRuntimeMutationBlocked = $legacyGuardLatchBefore
            if ($legacyCleanupFailed) { throw 'Synthetic legacy rollback-latch cleanup failed.' }
        }
        Write-Output 'idle-preflight-fixture: job-object-normal-exit-timeout-tree-stop-unowned-refusal-and-first-write-latches-passed'
    } finally {
        $runtimeCleanupFailureCount = 0
        foreach ($job in @($unownedServiceJob,$timeoutJob,$normalJob)) {
            if (-not $job) { continue }
            try {
                if (-not $job.TreeStopped) {
                    $cleanupResult = $job.TerminateAndWait()
                    if (-not $cleanupResult.TreeStopped) { $runtimeCleanupFailureCount++ }
                }
            } catch {
                $runtimeCleanupFailureCount++
            } finally {
                try { $job.Dispose() }
                catch { $runtimeCleanupFailureCount++ }
            }
        }
        $env:ProgramFiles = $runtimeOriginalProgramFiles
        $env:ProgramData = $runtimeOriginalProgramData
        foreach ($name in $runtimeGlobalNames) {
            $saved = $runtimeGlobalSnapshot[$name]
            if ($saved.Exists) { Set-Variable -Name $name -Scope Script -Value $saved.Value }
            else { Remove-Variable -Name $name -Scope Script -ErrorAction SilentlyContinue }
        }
        Remove-Variable -Name runtimeStopMutationCalls,runtimeStopRefusalCause -Scope Script -ErrorAction SilentlyContinue
        if ($runtimeCleanupFailureCount -gt 0) { throw 'Synthetic Job Object fixture cleanup was not fully proven.' }
    }

} catch {
    $failure = $_
    $failureType = 'other'
    $failureLine = 'unknown'
    $failureSource = 'other'
    $failureCommand = 'other'
    try {
        $candidateSource = [IO.Path]::GetFileName([string]$failure.InvocationInfo.ScriptName)
        if ($candidateSource -match '^(?:test_windows_idle_preflight|windows_[a-z0-9_-]+)\.ps1$') { $failureSource = $candidateSource }
        if ($failure.Exception -is [System.Management.Automation.CommandNotFoundException]) {
            $candidateCommand = [string]$failure.Exception.CommandName
            if ($candidateCommand -match '^[A-Za-z][A-Za-z0-9-]{0,63}$') { $failureCommand = $candidateCommand }
        }
        $candidateType = [string]$failure.Exception.GetType().Name
        if ($candidateType -match '^[A-Za-z][A-Za-z0-9]{0,63}$') { $failureType = $candidateType }
        $candidateLine = [int]$failure.InvocationInfo.ScriptLineNumber
        if ($candidateLine -ge 1 -and $candidateLine -le 2500) {
            $failureLine = [string]$candidateLine
        } else {
            $frames = [regex]::Matches([string]$failure.ScriptStackTrace, 'test_windows_idle_preflight\.ps1: line (\d{1,5})', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if ($frames.Count -gt 0) { $failureLine = $frames[$frames.Count - 1].Groups[1].Value }
        }
    } catch {}
    Write-Output ('idle-preflight-fixture: failure type=' + $failureType + ' source=' + $failureSource + ' command=' + $failureCommand + ' line=' + $failureLine)
    throw
} finally {
    try {
        if ($legacyFixture) { Remove-CvrSyntheticLegacyPreimage -Fixture $legacyFixture }
    } finally {
        try {
            if ($runtimeProbeProcesses.Count -gt 0) {
                Stop-PreflightRuntimeProbeProcesses -Processes $runtimeProbeProcesses -StopPaths $runtimeProbeStopPaths
            }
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
}
Write-Output 'Windows public Capture/Plan/Preflight and core-owned DNS/HTTP probes passed synthetic owner, service-stage-pin, timeout, sentinel, idle, receipt-schema, restore, reparse, drift, refusal, and cleanup checks.'
