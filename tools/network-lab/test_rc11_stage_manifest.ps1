param(
    [Parameter(Mandatory = $true)]
    [string]$SourceRoot
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Assert-StageTest([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Get-StageBytesSha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Read-ZipEntryBytes([IO.Compression.ZipArchiveEntry]$Entry) {
    $source = $Entry.Open()
    $memory = [IO.MemoryStream]::new()
    try { $source.CopyTo($memory); return ,$memory.ToArray() }
    finally { $source.Dispose(); $memory.Dispose() }
}
function Invoke-StagePack(
    [string]$Packager, [string]$SyntheticSource, [string]$SourceSha,
    [string]$BuildPath, [string]$InputsPath, [string]$CorePath, [string]$CoreSha,
    [string]$RecoveryPath, [string]$UpdatePath, [string]$OutputPath, [string]$RecordPath,
    [Parameter(Mandatory = $true)]
    [ValidateSet('positive-package','reject-rc10-build','reject-dependency-pin','reject-source-sha','reject-source-bytes','reject-recovery-installer','synthetic-timeout','synthetic-output-error','synthetic-pipe-drain')]
    [string]$CaseId,
    [ValidateRange(1, 30000)]
    [int]$TimeoutMilliseconds = 30000
) {
    $python = (Get-Command python.exe -ErrorAction Stop).Source
    $packArgs = @(
        'pack', '--source-root', $SyntheticSource, '--source-sha', $SourceSha,
        '--build-report', $BuildPath, '--inputs', $InputsPath, '--core', $CorePath,
        '--native-core-sha256', $CoreSha, '--recovery-installer', $RecoveryPath,
        '--update-installer', $UpdatePath, '--output', $OutputPath, '--record', $RecordPath
    )
    $arguments = @($Packager) + $packArgs
    foreach ($argument in $arguments) {
        if ($argument.Contains('"')) { throw 'Unsafe Python argument.' }
    }
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $python
    $startInfo.Arguments = (@($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [Text.UTF8Encoding]::new($false, $true)
    $startInfo.StandardErrorEncoding = [Text.UTF8Encoding]::new($false, $true)
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $started = $false
    $diagnosticWritten = $false
    $stdoutTask = $null
    $stderrTask = $null
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $startSucceeded = $false
        try { $startSucceeded = $process.Start() } catch {}
        if (-not $startSucceeded) {
            $elapsedMilliseconds = [long]$watch.ElapsedMilliseconds
            Write-Host ("STCVRC_STAGE_PACK case={0} outcome=start-failed elapsedMs={1} waitLimitMs={2} childStarted=false childExited=unknown cleanupWaitMs=0 stdoutDrain=unknown stderrDrain=unknown" -f $CaseId, $elapsedMilliseconds, $TimeoutMilliseconds)
            $diagnosticWritten = $true
            throw "Python stage packager case $CaseId did not start."
        }
        $started = $true
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $streamTasks = [System.Threading.Tasks.Task[]]@($stdoutTask, $stderrTask)
        $processExited = $process.WaitForExit($TimeoutMilliseconds)
        $timedOut = -not $processExited
        $timeoutPhase = 'process-wait'
        if ($processExited) {
            $timeoutPhase = 'output-drain'
            $remainingWaitMilliseconds = [int][Math]::Max(0, $TimeoutMilliseconds - [int]$watch.ElapsedMilliseconds)
            $outputWaitTimedOut = $remainingWaitMilliseconds -le 0
            if ($remainingWaitMilliseconds -gt 0) {
                try {
                    if (-not [System.Threading.Tasks.Task]::WaitAll($streamTasks, $remainingWaitMilliseconds)) {
                        $outputWaitTimedOut = $true
                    }
                } catch {}
            }
            if ($outputWaitTimedOut -or -not $stdoutTask.IsCompleted -or -not $stderrTask.IsCompleted) { $timedOut = $true }
        }
        if ($timedOut) {
            $cleanupWatch = [Diagnostics.Stopwatch]::StartNew()
            try { if (-not $process.HasExited) { $process.Kill() } } catch {}
            $cleanupRemainingMilliseconds = [int][Math]::Max(0, 5000 - [int]$cleanupWatch.ElapsedMilliseconds)
            if (-not $process.HasExited -and $cleanupRemainingMilliseconds -gt 0) {
                try { $null = $process.WaitForExit($cleanupRemainingMilliseconds) } catch {}
            }
            $childExited = $process.HasExited
            $cleanupRemainingMilliseconds = [int][Math]::Max(0, 5000 - [int]$cleanupWatch.ElapsedMilliseconds)
            if ($childExited -and $cleanupRemainingMilliseconds -gt 0) {
                try { $null = [System.Threading.Tasks.Task]::WaitAll($streamTasks, $cleanupRemainingMilliseconds) } catch {}
            }
            $stdoutDrain = if (-not $stdoutTask.IsCompleted) { 'pending' } elseif ($stdoutTask.IsCanceled) { 'canceled' } elseif ($stdoutTask.IsFaulted) { 'faulted' } else { 'complete' }
            $stderrDrain = if (-not $stderrTask.IsCompleted) { 'pending' } elseif ($stderrTask.IsCanceled) { 'canceled' } elseif ($stderrTask.IsFaulted) { 'faulted' } else { 'complete' }
            $cleanupWaitMilliseconds = [long]$cleanupWatch.ElapsedMilliseconds
            $elapsedMilliseconds = [long]$watch.ElapsedMilliseconds
            $childExitedValue = if ($childExited) { 'true' } else { 'false' }
            Write-Host ("STCVRC_STAGE_PACK case={0} outcome=timeout timeoutPhase={1} elapsedMs={2} waitLimitMs={3} childStarted=true childExited={4} cleanupWaitMs={5} stdoutDrain={6} stderrDrain={7}" -f $CaseId, $timeoutPhase, $elapsedMilliseconds, $TimeoutMilliseconds, $childExitedValue, $cleanupWaitMilliseconds, $stdoutDrain, $stderrDrain)
            $diagnosticWritten = $true
            if (-not $childExited) { throw 'Python stage packager stop could not be proven.' }
            if ($stdoutDrain -ne 'complete' -or $stderrDrain -ne 'complete') { throw 'Python stage packager output streams did not drain within cleanup bound.' }
            throw ("Python stage packager case {0} exceeded {1} ms." -f $CaseId, $TimeoutMilliseconds)
        }
        $stdoutDrain = if ($stdoutTask.IsCanceled) { 'canceled' } elseif ($stdoutTask.IsFaulted) { 'faulted' } else { 'complete' }
        $stderrDrain = if ($stderrTask.IsCanceled) { 'canceled' } elseif ($stderrTask.IsFaulted) { 'faulted' } else { 'complete' }
        if ($stdoutDrain -ne 'complete' -or $stderrDrain -ne 'complete') {
            $elapsedMilliseconds = [long]$watch.ElapsedMilliseconds
            Write-Host ("STCVRC_STAGE_PACK case={0} outcome=stream-failed elapsedMs={1} waitLimitMs={2} childStarted=true childExited=true cleanupWaitMs=0 stdoutDrain={3} stderrDrain={4}" -f $CaseId, $elapsedMilliseconds, $TimeoutMilliseconds, $stdoutDrain, $stderrDrain)
            $diagnosticWritten = $true
            throw 'Python stage packager output could not be read.'
        }
        $output = @()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($stdout.Length -gt 0) { $output += $stdout }
        if ($stderr.Length -gt 0) { $output += $stderr }
        $exitCode = [int]$process.ExitCode
        $elapsedMilliseconds = [long]$watch.ElapsedMilliseconds
        Write-Host ("STCVRC_STAGE_PACK case={0} outcome=exit elapsedMs={1} waitLimitMs={2} childStarted=true childExited=true cleanupWaitMs=0 exitCode={3} stdoutDrain=complete stderrDrain=complete" -f $CaseId, $elapsedMilliseconds, $TimeoutMilliseconds, $exitCode)
        $diagnosticWritten = $true
        return [PSCustomObject]@{ ExitCode = $exitCode; StdOut = $stdout; StdErr = $stderr; Output = $output }
    } catch {
        if ($diagnosticWritten) { throw }
        throw "Python stage packager case $CaseId failed."
    } finally {
        if ($started -and -not $diagnosticWritten) {
            $cleanupWatch = [Diagnostics.Stopwatch]::StartNew()
            try { if (-not $process.HasExited) { $process.Kill() } } catch {}
            $cleanupRemainingMilliseconds = [int][Math]::Max(0, 5000 - [int]$cleanupWatch.ElapsedMilliseconds)
            if (-not $process.HasExited -and $cleanupRemainingMilliseconds -gt 0) {
                try { $null = $process.WaitForExit($cleanupRemainingMilliseconds) } catch {}
            }
            $childExited = $process.HasExited
            $cleanupRemainingMilliseconds = [int][Math]::Max(0, 5000 - [int]$cleanupWatch.ElapsedMilliseconds)
            if ($childExited -and $stdoutTask -and $stderrTask -and $cleanupRemainingMilliseconds -gt 0) {
                try {
                    $streamTasks = [System.Threading.Tasks.Task[]]@($stdoutTask, $stderrTask)
                    $null = [System.Threading.Tasks.Task]::WaitAll($streamTasks, $cleanupRemainingMilliseconds)
                } catch {}
            }
            $cleanupWaitMilliseconds = [long]$cleanupWatch.ElapsedMilliseconds
            $stdoutDrain = if (-not $stdoutTask -or -not $stdoutTask.IsCompleted) { 'pending' } elseif ($stdoutTask.IsCanceled) { 'canceled' } elseif ($stdoutTask.IsFaulted) { 'faulted' } else { 'complete' }
            $stderrDrain = if (-not $stderrTask -or -not $stderrTask.IsCompleted) { 'pending' } elseif ($stderrTask.IsCanceled) { 'canceled' } elseif ($stderrTask.IsFaulted) { 'faulted' } else { 'complete' }
            $elapsedMilliseconds = [long]$watch.ElapsedMilliseconds
            $childExitedValue = if ($childExited) { 'true' } else { 'false' }
            Write-Host ("STCVRC_STAGE_PACK case={0} outcome=aborted elapsedMs={1} waitLimitMs={2} childStarted=true childExited={3} cleanupWaitMs={4} stdoutDrain={5} stderrDrain={6}" -f $CaseId, $elapsedMilliseconds, $TimeoutMilliseconds, $childExitedValue, $cleanupWaitMilliseconds, $stdoutDrain, $stderrDrain)
            $diagnosticWritten = $true
            if (-not $childExited) { throw 'Python stage packager stop could not be proven.' }
            if ($stdoutDrain -ne 'complete' -or $stderrDrain -ne 'complete') { throw 'Python stage packager output streams did not drain within cleanup bound.' }
        }
        try { $process.Dispose() } catch {}
    }
}
function Assert-PackageRejected(
    [string]$Packager, [string]$SyntheticSource, [string]$SourceSha,
    [string]$BuildPath, [string]$InputsPath, [string]$CorePath, [string]$CoreSha,
    [string]$RecoveryPath, [string]$UpdatePath, [string]$OutputPath, [string]$RecordPath,
    [string]$Case,
    [Parameter(Mandatory = $true)]
    [ValidateSet('reject-rc10-build','reject-dependency-pin','reject-source-sha','reject-source-bytes','reject-recovery-installer')]
    [string]$CaseId,
    [Parameter(Mandatory = $true)]
    [string]$ExpectedDiagnostic
) {
    $result = Invoke-StagePack $Packager $SyntheticSource $SourceSha $BuildPath $InputsPath $CorePath $CoreSha $RecoveryPath $UpdatePath $OutputPath $RecordPath -CaseId $CaseId -TimeoutMilliseconds 30000
    Assert-StageTest ($result.ExitCode -ne 0) "$CaseId case was accepted by the RC11 stage packager."
    $expectedStderr = "RC11 stage packaging failed: $ExpectedDiagnostic"
    $actualStderr = $result.StdErr.TrimEnd([char[]]@([char]13, [char]10))
    Assert-StageTest ($actualStderr -ceq $expectedStderr) "$CaseId case rejected for an unexpected diagnostic."
    Assert-StageTest ($result.StdOut.Length -eq 0) "$CaseId case wrote unexpected stdout."
    Assert-StageTest (-not (Test-Path -LiteralPath $OutputPath) -and -not (Test-Path -LiteralPath $RecordPath)) "$CaseId case left a partial stage package."
}
function Assert-StagePackSucceeded([object]$Result, [string]$CaseId) {
    Assert-StageTest ($Result.ExitCode -eq 0) "$CaseId package was rejected."
}

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('stcvrc-rc11-stage-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $tempRoot) { throw 'RC11 stage fixture path unexpectedly exists.' }
$null = New-Item -ItemType Directory -Path $tempRoot
$fixtureBehaviorFailures = [Collections.Generic.List[string]]::new()
try {
    $syntheticSource = Join-Path $tempRoot 'source'
    $null = New-Item -ItemType Directory -Path $syntheticSource
    $packager = Join-Path $SourceRoot 'tools\network-lab\rc11_stage_package.py'
    $sourceNames = @(
        'tools/network-lab/windows_idle_capture_operator.ps1',
        'tools/network-lab/windows_core_preimage_paths.ps1',
        'tools/network-lab/windows_idle_baseline_guard.ps1',
        'tools/network-lab/windows_idle_transaction.ps1',
        'tools/network-lab/windows_idle_preflight_package_writer.ps1',
        'tools/network-lab/windows_idle_preflight.ps1',
        'tools/network-lab/windows_native_waits.ps1'
    )
    foreach ($name in $sourceNames) {
        $path = Join-Path $syntheticSource ($name -replace '/', '\')
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force
        [IO.File]::WriteAllText($path, "synthetic source: $name" + [string][char]10, [Text.UTF8Encoding]::new($false))
    }
    & git -C $syntheticSource init --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Could not initialize synthetic source revision.' }
    & git -C $syntheticSource config core.autocrlf false
    if ($LASTEXITCODE -ne 0) { throw 'Could not disable line-ending conversion for synthetic source.' }
    & git -C $syntheticSource config user.name 'STCVRC stage fixture'
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure synthetic source author.' }
    & git -C $syntheticSource config user.email 'stcvrc-stage-fixture@example.invalid'
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure synthetic source author email.' }
    & git -C $syntheticSource add -- tools
    if ($LASTEXITCODE -ne 0) { throw 'Could not stage synthetic source files.' }
    & git -C $syntheticSource commit --quiet -m 'Synthetic RC11 stage source'
    if ($LASTEXITCODE -ne 0) { throw 'Could not commit synthetic source files.' }
    $sourceSha = (& git -C $syntheticSource rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $sourceSha -notmatch '^[0-9a-f]{40}$') { throw 'Synthetic source SHA is invalid.' }

    $corePath = Join-Path $tempRoot 'verge-mihomo.exe'
    $recoveryPath = Join-Path $tempRoot 'Clash.Verge_2.5.8_x64-setup.exe'
    $updatePath = Join-Path $tempRoot 'Clash.Verge_2.5.10_x64-setup.exe'
    $coreBytes = [byte[]]@(0x4D, 0x5A, 0x52, 0x43, 0x31, 0x31)
    $recoveryBytes = [byte[]]@(0x52, 0x45, 0x43, 0x4F, 0x56, 0x45, 0x52)
    $updateBytes = [byte[]]@(0x55, 0x50, 0x44, 0x41, 0x54, 0x45)
    [IO.File]::WriteAllBytes($corePath, $coreBytes)
    [IO.File]::WriteAllBytes($recoveryPath, $recoveryBytes)
    [IO.File]::WriteAllBytes($updatePath, $updateBytes)
    $coreSha = (Get-FileHash -LiteralPath $corePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $recoverySha = (Get-FileHash -LiteralPath $recoveryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $updateSha = (Get-FileHash -LiteralPath $updatePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $buildPath = Join-Path $tempRoot 'build.json'
    $inputsPath = Join-Path $tempRoot 'inputs.json'
    $build = [ordered]@{
        schema_version = 1
        status = 'fresh-source-build'
        build_host = 'windows/amd64'
        recipe_commit = $sourceSha
        version = '1.19.33-STCVRC-rc.11'
        core_source_commit = 'a884ad53a3999dd35acab979e0bb040c47f6dbc9'
        selected_dependency_versions = @{
            'github.com/gobwas/ws' = 'v1.5.0'
            'github.com/insomniacslk/dhcp' = 'v0.0.0-20260719225207-c76316d4aa82'
            'golang.org/x/crypto' = 'v0.60.0'
            'golang.org/x/net' = 'v0.64.0'
            'golang.org/x/sync' = 'v0.25.0'
            'golang.org/x/sys' = 'v0.50.0'
            'golang.org/x/term' = 'v0.48.0'
            'golang.org/x/text' = 'v0.44.0'
            'golang.org/x/tools' = 'v0.52.0'
            'golang.org/x/mod' = 'v0.42.0'
            'golang.org/x/telemetry' = 'v0.0.0-20261009151841-97e8ea77aa2a'
        }
        artifacts = @(@{
            name = 'verge-mihomo.exe'
            target = 'windows/amd64'
            sha256 = $coreSha
            size = $coreBytes.Length
        })
    }
    [IO.File]::WriteAllText($buildPath, (ConvertTo-Json -InputObject $build -Depth 8), [Text.UTF8Encoding]::new($false))
    $inputs = [ordered]@{
        repository = 'clash-verge-rev/clash-verge-rev'
        releases = @(
            @{
                version = '2.5.8'
                tag = 'v2.5.8'
                releaseId = 258
                serviceInstallHelperSha256 = ('1' * 64)
                assets = @{ installer = @{
                    file = 'Clash.Verge_2.5.8_x64-setup.exe'
                    name = 'Clash.Verge_2.5.8_x64-setup.exe'
                    id = 2580
                    size = $recoveryBytes.Length
                    sha256 = $recoverySha
                    url = 'https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v2.5.8/Clash.Verge_2.5.8_x64-setup.exe'
                } }
            },
            @{
                version = '2.5.10'
                tag = 'v2.5.10'
                releaseId = 2510
                serviceInstallHelperSha256 = ('2' * 64)
                assets = @{ installer = @{
                    file = 'Clash.Verge_2.5.10_x64-setup.exe'
                    name = 'Clash.Verge_2.5.10_x64-setup.exe'
                    id = 25100
                    size = $updateBytes.Length
                    sha256 = $updateSha
                    url = 'https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v2.5.10/Clash.Verge_2.5.10_x64-setup.exe'
                } }
            }
        )
    }
    [IO.File]::WriteAllText($inputsPath, (ConvertTo-Json -InputObject $inputs -Depth 10), [Text.UTF8Encoding]::new($false))
    $timeoutPackager = Join-Path $tempRoot 'timeout-child.py'
    $timeoutCode = @(
        'import sys'
        'import time'
        'marker = "STCVRC_SYNTHETIC_PRIVATE_PATH"'
        'print(marker, flush=True)'
        'print(marker, file=sys.stderr, flush=True)'
        'time.sleep(60)'
        ''
    )
    [IO.File]::WriteAllText($timeoutPackager, ([string]::Join([string][char]10, $timeoutCode)), [Text.UTF8Encoding]::new($false))
    $timeoutOutputPath = Join-Path $tempRoot 'timeout-stage.zip'
    $timeoutRecordPath = Join-Path $tempRoot 'timeout-stage.json'
    $timeoutCapture = [Collections.Generic.List[object]]::new()
    $timeoutFailure = $null
    try {
        Invoke-StagePack $timeoutPackager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $timeoutOutputPath $timeoutRecordPath -CaseId 'synthetic-timeout' -TimeoutMilliseconds 250 6>&1 |
            ForEach-Object { $timeoutCapture.Add($_) }
    } catch {
        $timeoutFailure = $_.Exception.Message
    }
    Assert-StageTest ($timeoutFailure -ceq 'Python stage packager case synthetic-timeout exceeded 250 ms.') 'Synthetic child did not exercise the bounded Python timeout branch.'
    Assert-StageTest ($timeoutFailure -notmatch 'STCVRC_SYNTHETIC_PRIVATE_PATH') 'Synthetic timeout exposed captured child output.'
    $timeoutMessages = @($timeoutCapture | ForEach-Object {
        if ($_ -is [System.Management.Automation.InformationRecord]) { [string]$_.MessageData }
        else { [string]$_ }
    })
    $timeoutDiagnostics = @($timeoutMessages | Where-Object { $_ -match '^STCVRC_STAGE_PACK ' })
    Assert-StageTest ($timeoutDiagnostics.Count -eq 1) 'Synthetic timeout did not emit exactly one sanitized stage-pack diagnostic.'
    $timeoutDiagnosticMatch = [regex]::Match($timeoutDiagnostics[0], '^STCVRC_STAGE_PACK case=synthetic-timeout outcome=timeout timeoutPhase=process-wait elapsedMs=(\d+) waitLimitMs=250 childStarted=true childExited=true cleanupWaitMs=(\d+) stdoutDrain=complete stderrDrain=complete$')
    Assert-StageTest $timeoutDiagnosticMatch.Success 'Synthetic timeout did not confirm this child exit and bounded stream drain.'
    $timeoutElapsedMilliseconds = [long]$timeoutDiagnosticMatch.Groups[1].Value
    $timeoutCleanupMilliseconds = [long]$timeoutDiagnosticMatch.Groups[2].Value
    Assert-StageTest ($timeoutElapsedMilliseconds -ge 250 -and $timeoutElapsedMilliseconds -lt 7000) 'Synthetic timeout exceeded its short bounded fixture window.'
    Assert-StageTest ($timeoutCleanupMilliseconds -ge 0 -and $timeoutCleanupMilliseconds -le 5000) 'Synthetic timeout exceeded the existing bounded cleanup wait.'

    $goodOutput = Join-Path $tempRoot 'RC11-WINDOWS-STAGE.zip'
    $goodRecord = Join-Path $tempRoot 'RC11-WINDOWS-STAGE.json'
    $packed = Invoke-StagePack $packager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $goodOutput $goodRecord -CaseId 'positive-package' -TimeoutMilliseconds 30000
    Assert-StagePackSucceeded $packed 'positive-package'
    $outputErrorPackager = Join-Path $tempRoot 'output-error-child.py'
    $privateOutputMarker = 'STCVRC_SYNTHETIC_PRIVATE_PATH'
    $outputErrorCode = @(
        'import sys'
        'marker = "STCVRC_SYNTHETIC_PRIVATE_PATH"'
        'print(marker, flush=True)'
        'print(marker, file=sys.stderr, flush=True)'
        'raise SystemExit(1)'
        ''
    )
    [IO.File]::WriteAllText($outputErrorPackager, ([string]::Join([string][char]10, $outputErrorCode)), [Text.UTF8Encoding]::new($false))
    $outputErrorResult = Invoke-StagePack $outputErrorPackager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $timeoutOutputPath $timeoutRecordPath -CaseId 'synthetic-output-error' -TimeoutMilliseconds 30000
    Assert-StageTest ($outputErrorResult.StdOut.Contains($privateOutputMarker) -and $outputErrorResult.StdErr.Contains($privateOutputMarker)) 'Synthetic error fixture did not exercise both child output streams.'
    $capturedOutputFailure = $null
    try { Assert-StagePackSucceeded $outputErrorResult 'synthetic-output-error' } catch { $capturedOutputFailure = $_.Exception.Message }
    Assert-StageTest ($capturedOutputFailure -ceq 'synthetic-output-error package was rejected.') 'Synthetic child failure did not produce a sanitized result.'

    $pipeDrainPackager = Join-Path $tempRoot 'pipe-drain-child.py'
    $pipeDrainCode = @(
        'import subprocess'
        'import sys'
        'subprocess.Popen([sys.executable, "-c", "import time; time.sleep(8)"], stdout=sys.stdout, stderr=sys.stderr)'
        'print("synthetic child launched", flush=True)'
        ''
    )
    [IO.File]::WriteAllText($pipeDrainPackager, ([string]::Join([string][char]10, $pipeDrainCode)), [Text.UTF8Encoding]::new($false))
    $pipeDrainCapture = [Collections.Generic.List[object]]::new()
    $pipeDrainFailure = $null
    $pipeDrainWatch = [Diagnostics.Stopwatch]::StartNew()
    try {
        Invoke-StagePack $pipeDrainPackager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $timeoutOutputPath $timeoutRecordPath -CaseId 'synthetic-pipe-drain' -TimeoutMilliseconds 250 6>&1 |
            ForEach-Object { $pipeDrainCapture.Add($_) }
    } catch {
        $pipeDrainFailure = $_.Exception.Message
    }
    $pipeDrainElapsedMilliseconds = [long]$pipeDrainWatch.ElapsedMilliseconds
    while ($pipeDrainWatch.ElapsedMilliseconds -lt 8500) { Start-Sleep -Milliseconds 50 }
    $pipeDrainMessages = @($pipeDrainCapture | ForEach-Object {
        if ($_ -is [System.Management.Automation.InformationRecord]) { [string]$_.MessageData }
        else { [string]$_ }
    })
    $pipeDrainDiagnostics = @($pipeDrainMessages | Where-Object { $_ -match '^STCVRC_STAGE_PACK ' })
    $pipeDrainMatch = if ($pipeDrainDiagnostics.Count -eq 1) {
        [regex]::Match($pipeDrainDiagnostics[0], '^STCVRC_STAGE_PACK case=synthetic-pipe-drain outcome=timeout timeoutPhase=output-drain elapsedMs=(\d+) waitLimitMs=250 childStarted=true childExited=true cleanupWaitMs=(\d+) stdoutDrain=pending stderrDrain=pending$')
    } else { [regex]::Match('', '(?!)') }
    if (
        $pipeDrainFailure -cne 'Python stage packager output streams did not drain within cleanup bound.' -or
        -not $pipeDrainMatch.Success -or
        $pipeDrainElapsedMilliseconds -ge 7000 -or
        [long]$pipeDrainMatch.Groups[2].Value -gt 5500
    ) {
        $fixtureBehaviorFailures.Add('synthetic-pipe-drain')
    }

    $record = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($goodRecord, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    Assert-StageTest ($record.schemaVersion -eq 1 -and $record.releaseTag -ceq 'stcvrc-1.19.33-rc.11' -and $record.sourceCommit -ceq $sourceSha) 'External stage record did not bind RC11 and its exact source.'
    Assert-StageTest ($record.sourceManifest.path -ceq 'source-manifest.json' -and $record.sourceManifest.sha256 -match '^[0-9a-f]{64}$') 'External stage manifest pin is malformed.'
    Assert-StageTest ($record.archive.sha256 -ceq (Get-FileHash -LiteralPath $goodOutput -Algorithm SHA256).Hash.ToLowerInvariant()) 'External stage archive pin does not match its bytes.'
    Assert-StageTest ($record.core.sha256 -ceq $coreSha -and $record.core.size -eq $coreBytes.Length) 'Staged core is not bound to the fresh Windows build.'
    Assert-StageTest ($record.cvrInstallers.'2.5.8'.sha256 -ceq $recoverySha -and $record.cvrInstallers.'2.5.10'.sha256 -ceq $updateSha) 'Staged installers are not bound to both CVR release pins.'
    Assert-StageTest ($record.inputManifestSha256 -ceq (Get-FileHash -LiteralPath $inputsPath -Algorithm SHA256).Hash.ToLowerInvariant()) 'External stage record does not bind the input manifest.'
    Assert-StageTest (@($record.sourceFiles).Count -eq $sourceNames.Count) 'External stage record omitted an allowlisted source file.'
    Assert-StageTest (@($record.cvrServiceInstallHelpers).Count -eq 2) 'External stage record omitted provenance for both Service IPC helpers.'

    $archive = [IO.Compression.ZipFile]::OpenRead($goodOutput)
    try {
        $manifestEntry = $archive.GetEntry('source-manifest.json')
        Assert-StageTest ($null -ne $manifestEntry) 'Stage archive has no schema-1 manifest.'
        $manifestBytes = Read-ZipEntryBytes $manifestEntry
        $manifestSha = Get-StageBytesSha256 $manifestBytes
        Assert-StageTest ($manifestSha -ceq $record.sourceManifest.sha256) 'External manifest digest does not pin archive bytes.'
        $manifest = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($manifestBytes)) -ErrorAction Stop
        Assert-StageTest ($manifest.schemaVersion -eq 1 -and @($manifest.files).Count -eq 10) 'Source manifest schema or file count is wrong.'
        $expectedFiles = @($sourceNames)
        $expectedFiles += @(
            'payload/verge-mihomo.exe',
            'payload/Clash.Verge_2.5.8_x64-setup.exe',
            'payload/Clash.Verge_2.5.10_x64-setup.exe'
        )
        $expectedFiles = @($expectedFiles | Sort-Object)
        $actualFiles = @($manifest.files | ForEach-Object { [string]$_.path } | Sort-Object)
        Assert-StageTest (($actualFiles -join ([string][char]10)) -ceq ($expectedFiles -join ([string][char]10))) 'Stage manifest does not contain the explicit RC11 file allowlist.'
        Assert-StageTest (-not (@($manifest.files | Where-Object { $_.path -ceq 'source-manifest.json' }).Count)) 'Source manifest recursively lists itself.'
        foreach ($entry in @($manifest.files)) {
            Assert-StageTest ($entry.path -notmatch '(^/|\\|:|(^|/)\.\.?(/|$))') 'Source manifest contains an unsafe path.'
            $zipEntry = $archive.GetEntry([string]$entry.path)
            Assert-StageTest ($null -ne $zipEntry) 'A source manifest file is missing from the package.'
            Assert-StageTest ((Get-StageBytesSha256 (Read-ZipEntryBytes $zipEntry)) -ceq [string]$entry.sha256) 'A packaged stage file does not match its manifest.'
        }
        $archiveNames = @($archive.Entries | ForEach-Object { $_.FullName } | Sort-Object)
        $expectedNames = @('source-manifest.json') + @($manifest.files | ForEach-Object { [string]$_.path })
        $expectedNames = @($expectedNames | Sort-Object)
        Assert-StageTest (($archiveNames -join ([string][char]10)) -ceq ($expectedNames -join ([string][char]10))) 'Stage archive has missing or unlisted entries.'

        $stageRoot = Join-Path $tempRoot 'protected-stage'
        $null = New-Item -ItemType Directory -Path $stageRoot
        . (Join-Path $SourceRoot 'tools\network-lab\windows_idle_transaction.ps1')
        $null = Set-CvrIdleCaptureAcl -Path $stageRoot -Directory
        $allPaths = @('source-manifest.json') + @($manifest.files | ForEach-Object { [string]$_.path })
        $directoryPaths = @()
        foreach ($relativePath in $allPaths) {
            $parts = $relativePath.Split('/')
            for ($depth = 1; $depth -lt $parts.Length; $depth++) {
                $directoryPaths += ($parts[0..($depth - 1)] -join '/')
            }
        }
        foreach ($relativeDirectory in @($directoryPaths | Select-Object -Unique | Sort-Object Length)) {
            $directoryPath = Join-Path $stageRoot ($relativeDirectory -replace '/', '\')
            $null = New-Item -ItemType Directory -Path $directoryPath
            $null = Set-CvrIdleCaptureAcl -Path $directoryPath -Directory
        }
        foreach ($relativePath in $allPaths) {
            $targetPath = Join-Path $stageRoot ($relativePath -replace '/', '\')
            $empty = [IO.File]::Open($targetPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $empty.Dispose()
            $null = Set-CvrIdleCaptureAcl -Path $targetPath
            $entry = $archive.GetEntry([string]$relativePath)
            Assert-StageTest ($null -ne $entry) 'Archive member disappeared before protected-stage copy.'
            $sourceStream = $entry.Open()
            $targetStream = [IO.File]::Open($targetPath, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $sourceStream.CopyTo($targetStream) } finally { $targetStream.Dispose(); $sourceStream.Dispose() }
        }

        $expectedRoot = [IO.Path]::GetFullPath($stageRoot)
        $wrongPin = if ($manifestSha[0] -ceq '0') { '1' + $manifestSha.Substring(1) } else { '0' + $manifestSha.Substring(1) }
        $wrongDigestRejected = $false
        try {
            $null = Get-CvrIdlePackageStageBinding -StageRoot $expectedRoot -ExpectedStageRoot $expectedRoot -ExpectedPackageManifestSha256 $wrongPin
        } catch { $wrongDigestRejected = $true }
        Assert-StageTest $wrongDigestRejected 'Wrong external source-manifest SHA256 reached stage handoff.'
        $binding = $null
        try {
            $binding = Get-CvrIdlePackageStageBinding -StageRoot $expectedRoot -ExpectedStageRoot $expectedRoot -ExpectedPackageManifestSha256 $manifestSha
            Assert-StageTest ($binding.SourceManifestSha256 -ceq $manifestSha -and $binding.OpenFiles.Count -eq 11) 'Verified package did not bind the manifest and every listed file.'
        } finally {
            if ($binding) {
                foreach ($handle in $binding.OpenFiles) {
                    try { $handle.Dispose() } catch { }
                }
            }
        }

        $tamperPath = Join-Path $stageRoot 'payload\verge-mihomo.exe'
        $tampered = [IO.File]::Open($tamperPath, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        try { $tampered.Position = $tampered.Length; $tampered.WriteByte(0x42) } finally { $tampered.Dispose() }
        $tamperRejected = $false
        try {
            $null = Get-CvrIdlePackageStageBinding -StageRoot $expectedRoot -ExpectedStageRoot $expectedRoot -ExpectedPackageManifestSha256 $manifestSha
        } catch { $tamperRejected = $true }
        Assert-StageTest $tamperRejected 'Tampered staged core reached a successful handoff.'
        $archive.Dispose()
    } catch {
        if ($archive) { $archive.Dispose() }
        throw
    }

    $badBuildPath = Join-Path $tempRoot 'wrong-release-build.json'
    $badBuild = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $build -Depth 8) -ErrorAction Stop
    $badBuild.version = '1.19.33-STCVRC-rc.10'
    [IO.File]::WriteAllText($badBuildPath, (ConvertTo-Json -InputObject $badBuild -Depth 8), [Text.UTF8Encoding]::new($false))
    $badReleaseZip = Join-Path (Join-Path $tempRoot 'reject-rc10-build') 'RC11-WINDOWS-STAGE.zip'
    $badReleaseRecord = Join-Path (Join-Path $tempRoot 'reject-rc10-build') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $badBuildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $badReleaseZip $badReleaseRecord 'RC10 build identity' 'reject-rc10-build' 'source build is not the pinned RC11 candidate'

    $badDependencyBuildPath = Join-Path $tempRoot 'wrong-dependency-build.json'
    $badDependencyBuild = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $build -Depth 8) -ErrorAction Stop
    $badDependencyBuild.selected_dependency_versions = @{
        'github.com/gobwas/ws' = 'v1.4.0'
        'github.com/insomniacslk/dhcp' = 'v0.0.0-20260719225207-c76316d4aa82'
    }
    [IO.File]::WriteAllText($badDependencyBuildPath, (ConvertTo-Json -InputObject $badDependencyBuild -Depth 8), [Text.UTF8Encoding]::new($false))
    $badDependencyZip = Join-Path (Join-Path $tempRoot 'reject-dependency-pin') 'RC11-WINDOWS-STAGE.zip'
    $badDependencyRecord = Join-Path (Join-Path $tempRoot 'reject-dependency-pin') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $badDependencyBuildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $badDependencyZip $badDependencyRecord 'wrong dependency pin' 'reject-dependency-pin' 'source build dependency pins mismatch'

    $wrongSourceSha = if ($sourceSha[0] -ceq '0') { '1' + $sourceSha.Substring(1) } else { '0' + $sourceSha.Substring(1) }
    $wrongSourceZip = Join-Path (Join-Path $tempRoot 'reject-source-sha') 'RC11-WINDOWS-STAGE.zip'
    $wrongSourceRecord = Join-Path (Join-Path $tempRoot 'reject-source-sha') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $wrongSourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $wrongSourceZip $wrongSourceRecord 'source SHA mismatch' 'reject-source-sha' 'source checkout does not match the reviewed SHA'

    $badInstaller = Join-Path $tempRoot 'tampered-recovery.exe'
    [IO.File]::WriteAllBytes($badInstaller, [byte[]]@(1, 2, 3, 4))
    $wrongInstallerZip = Join-Path (Join-Path $tempRoot 'reject-recovery-installer') 'RC11-WINDOWS-STAGE.zip'
    $wrongInstallerRecord = Join-Path (Join-Path $tempRoot 'reject-recovery-installer') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $badInstaller $updatePath $wrongInstallerZip $wrongInstallerRecord 'recovery installer mismatch' 'reject-recovery-installer' 'CVR 2.5.8 installer bytes do not match the release pin'

    $sourceTamperPath = Join-Path $syntheticSource 'tools\network-lab\windows_idle_preflight.ps1'
    [IO.File]::AppendAllText($sourceTamperPath, 'uncommitted source bytes', [Text.UTF8Encoding]::new($false))
    $sourceTamperZip = Join-Path (Join-Path $tempRoot 'reject-source-bytes') 'RC11-WINDOWS-STAGE.zip'
    $sourceTamperRecord = Join-Path (Join-Path $tempRoot 'reject-source-bytes') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $sourceTamperZip $sourceTamperRecord 'source bytes differing from exact commit' 'reject-source-bytes' 'stage source differs from its exact Git blob: tools/network-lab/windows_idle_preflight.ps1'



    if ($fixtureBehaviorFailures.Count -gt 0) {
        throw ('RC11 stage behavior checks failed: ' + (@($fixtureBehaviorFailures | Sort-Object -Unique) -join ','))
    }
    Write-Host 'RC11 stage package, external pins, Windows protection, wrong-digest, tamper and identity negatives passed.'
} finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction Stop
}
