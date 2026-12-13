param(
    [Parameter(Mandatory = $true)]
    [string]$SourceRoot
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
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
    [ValidateSet('positive-package','reject-rc10-build','reject-dependency-pin','reject-source-sha','reject-source-bytes','reject-recovery-installer','reject-swapped-ipc','reject-helper-bytes','reject-companion-binary','reject-license-digest','reject-source-identity','synthetic-timeout','synthetic-output-error','synthetic-pipe-drain')]
    [string]$CaseId,
    [ValidateRange(1, 30000)]
    [int]$TimeoutMilliseconds = 30000
) {
    $python = (Get-Command python.exe -ErrorAction Stop).Source
    $packArgs = @(
        'pack', '--source-root', $SyntheticSource, '--source-sha', $SourceSha,
        '--build-report', $BuildPath, '--inputs', $InputsPath, '--core', $CorePath,
        '--native-core-sha256', $CoreSha, '--recovery-installer', $RecoveryPath,
        '--update-installer', $UpdatePath,
        '--recovery-ipc-archive', $script:recoveryIpcArchivePath,
        '--update-ipc-archive', $script:updateIpcArchivePath,
        '--output', $OutputPath, '--record', $RecordPath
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
function Write-TestZip([string]$Path, [Collections.IDictionary]$Entries) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $archive = $null
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $true)
        foreach ($name in $Entries.Keys) {
            $entry = $archive.CreateEntry([string]$name, [IO.Compression.CompressionLevel]::NoCompression)
            $target = $entry.Open()
            try {
                [byte[]]$bytes = $Entries[$name]
                $target.Write($bytes, 0, $bytes.Length)
            } finally { $target.Dispose() }
        }
    } finally {
        if ($archive) { $archive.Dispose() }
        $stream.Dispose()
    }
}
function Assert-PackageRejected(
    [string]$Packager, [string]$SyntheticSource, [string]$SourceSha,
    [string]$BuildPath, [string]$InputsPath, [string]$CorePath, [string]$CoreSha,
    [string]$RecoveryPath, [string]$UpdatePath, [string]$OutputPath, [string]$RecordPath,
    [string]$Case,
    [Parameter(Mandatory = $true)]
    [ValidateSet('reject-rc10-build','reject-dependency-pin','reject-source-sha','reject-source-bytes','reject-recovery-installer','reject-swapped-ipc','reject-helper-bytes','reject-companion-binary','reject-license-digest','reject-source-identity')]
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
        'tools/network-lab/windows_idle_service_state.ps1',
        'tools/network-lab/windows_idle_transaction.ps1',
        'tools/network-lab/windows_legacy_state_transaction.ps1',
        'tools/network-lab/windows_idle_preflight_package_writer.ps1',
        'tools/network-lab/windows_idle_preflight.ps1',
        'tools/network-lab/windows_idle_preflight_target_operator.ps1',
        'tools/network-lab/windows_idle_target_runtime.ps1',
        'tools/network-lab/windows_native_acceptance.ps1',
        'tools/network-lab/windows_native_port_plan.ps1',
        'tools/network-lab/windows_native_udp_ports.py',
        'tools/network-lab/windows_ssh_fixture_cleanup.ps1',
        'tools/network-lab/windows_native_waits.ps1',
        'tools/network-lab/windows_idle_runtime_probes.ps1'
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
    $script:recoveryIpcArchivePath = Join-Path $tempRoot 'clash-verge-service-ipc-v2.7.6.zip'
    $script:updateIpcArchivePath = Join-Path $tempRoot 'clash-verge-service-ipc-v2.7.7.zip'
    $licenseBytes = [Text.Encoding]::UTF8.GetBytes("Synthetic Service IPC license`r`n")
    $sourceLicenseBytes = [Text.Encoding]::UTF8.GetBytes("Synthetic Service IPC license`n")
    $recoveryHelperBytes = [Text.Encoding]::UTF8.GetBytes('synthetic-v2.7.6-helper')
    $updateHelperBytes = [Text.Encoding]::UTF8.GetBytes('synthetic-v2.7.7-helper')
    $recoveryServiceBytes = [Text.Encoding]::UTF8.GetBytes('synthetic-v2.7.6-service')
    $updateServiceBytes = [Text.Encoding]::UTF8.GetBytes('synthetic-v2.7.7-service')
    Write-TestZip $script:recoveryIpcArchivePath @{
        'bin/clash-verge-service-install.exe' = $recoveryHelperBytes
        'bin/clash-verge-service.exe' = $recoveryServiceBytes
        'LICENSE' = $licenseBytes
    }
    Write-TestZip $script:updateIpcArchivePath @{
        'bin/clash-verge-service-install.exe' = $updateHelperBytes
        'bin/clash-verge-service.exe' = $updateServiceBytes
        'LICENSE' = $licenseBytes
    }
    $recoveryInstallerEntries = Join-Path $tempRoot 'recovery-installer-entries.zip'
    $updateInstallerEntries = Join-Path $tempRoot 'update-installer-entries.zip'
    Write-TestZip $recoveryInstallerEntries @{ 'resources/clash-verge-service-install.exe' = $recoveryHelperBytes }
    Write-TestZip $updateInstallerEntries @{ 'resources/clash-verge-service-install.exe' = $updateHelperBytes }
    Copy-Item -LiteralPath $recoveryInstallerEntries -Destination $recoveryPath
    Copy-Item -LiteralPath $updateInstallerEntries -Destination $updatePath
    $coreBytes = [byte[]]@(0x4D, 0x5A, 0x52, 0x43, 0x31, 0x31)
    [IO.File]::WriteAllBytes($corePath, $coreBytes)
    $recoveryBytes = [IO.File]::ReadAllBytes($recoveryPath)
    $updateBytes = [IO.File]::ReadAllBytes($updatePath)
    $recoveryIpcBytes = [IO.File]::ReadAllBytes($script:recoveryIpcArchivePath)
    $updateIpcBytes = [IO.File]::ReadAllBytes($script:updateIpcArchivePath)
    $coreSha = (Get-FileHash -LiteralPath $corePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $wasmSha = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    $recoverySha = (Get-FileHash -LiteralPath $recoveryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $updateSha = (Get-FileHash -LiteralPath $updatePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $recoveryIpcSha = Get-StageBytesSha256 $recoveryIpcBytes
    $updateIpcSha = Get-StageBytesSha256 $updateIpcBytes
    $recoveryHelperSha = Get-StageBytesSha256 $recoveryHelperBytes
    $updateHelperSha = Get-StageBytesSha256 $updateHelperBytes
    $licenseSha = Get-StageBytesSha256 $licenseBytes
    $sourceLicenseSha = Get-StageBytesSha256 $sourceLicenseBytes
    $buildPath = Join-Path $tempRoot 'build.json'
    $inputsPath = Join-Path $tempRoot 'inputs.json'
    $build = [ordered]@{
        schema_version = 1
        status = 'fresh-source-build'
        build_host = 'windows/amd64'
        recipe_commit = $sourceSha
        version = '1.19.33-STCVRC-rc.11'
        core_source_commit = 'a884ad53a3999dd35acab979e0bb040c47f6dbc9'
        wasm_sha256 = $wasmSha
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
        serviceIpcLicense = @{
            repository = 'clash-verge-rev/clash-verge-service-ipc'
            path = 'licenses/clash-verge-service-ipc/LICENSE'
            sourcePath = 'LICENSE'
            sourceCommit = '3ed29700b093190b5e7addcaa892e77f172af544'
            sourceSha256 = $sourceLicenseSha
            archiveSha256 = $licenseSha
        }
        releases = @(
            @{
                version = '2.5.8'; tag = 'v2.5.8'; releaseId = 258; serviceInstallHelperSha256 = $recoveryHelperSha
                serviceInstallHelperProvenance = @{
                    repository='clash-verge-rev/clash-verge-service-ipc'; tag='v2.7.6'; sourceCommit='b2a7427d6681c8d3780ab83a73f4dc21da2f22d6'
                    asset=@{ id=276; name='clash-verge-service-ipc-v2.7.6-x86_64-pc-windows-msvc.zip'; size=$recoveryIpcBytes.Length; sha256=$recoveryIpcSha; url='https://github.com/clash-verge-rev/clash-verge-service-ipc/releases/download/v2.7.6/clash-verge-service-ipc-v2.7.6-x86_64-pc-windows-msvc.zip' }
                    helper=@{ file='clash-verge-service-install.exe'; size=$recoveryHelperBytes.Length; sha256=$recoveryHelperSha }; licenseSha256=$licenseSha
                }
                assets=@{ installer=@{ file='Clash.Verge_2.5.8_x64-setup.exe'; name='Clash.Verge_2.5.8_x64-setup.exe'; id=2580; size=$recoveryBytes.Length; sha256=$recoverySha; url='https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v2.5.8/Clash.Verge_2.5.8_x64-setup.exe' } }
            },
            @{
                version = '2.5.10'; tag = 'v2.5.10'; releaseId = 2510; serviceInstallHelperSha256 = $updateHelperSha
                serviceInstallHelperProvenance = @{
                    repository='clash-verge-rev/clash-verge-service-ipc'; tag='v2.7.7'; sourceCommit='3ed29700b093190b5e7addcaa892e77f172af544'
                    asset=@{ id=277; name='clash-verge-service-ipc-v2.7.7-x86_64-pc-windows-msvc.zip'; size=$updateIpcBytes.Length; sha256=$updateIpcSha; url='https://github.com/clash-verge-rev/clash-verge-service-ipc/releases/download/v2.7.7/clash-verge-service-ipc-v2.7.7-x86_64-pc-windows-msvc.zip' }
                    helper=@{ file='clash-verge-service-install.exe'; size=$updateHelperBytes.Length; sha256=$updateHelperSha }; licenseSha256=$licenseSha
                }
                assets=@{ installer=@{ file='Clash.Verge_2.5.10_x64-setup.exe'; name='Clash.Verge_2.5.10_x64-setup.exe'; id=25100; size=$updateBytes.Length; sha256=$updateSha; url='https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v2.5.10/Clash.Verge_2.5.10_x64-setup.exe' } }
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
    Assert-StageTest ($record.cvrServiceInstallHelpers[0].serviceIpc.sourceCommit -ceq 'b2a7427d6681c8d3780ab83a73f4dc21da2f22d6' -and $record.cvrServiceInstallHelpers[0].installer.sha256 -ceq $recoverySha) 'Recovery helper source and installer pins do not agree.'
    Assert-StageTest ($record.cvrServiceInstallHelpers[1].sha256 -ceq $updateHelperSha -and $record.cvrServiceInstallHelpers[1].serviceIpc.asset.sha256 -ceq $updateIpcSha) 'Update helper is not tied to its pinned Service IPC asset.'
    $recoveryServiceSha = Get-StageBytesSha256 $recoveryServiceBytes
    $updateServiceSha = Get-StageBytesSha256 $updateServiceBytes
    Assert-StageTest ($record.cvrServiceInstallHelpers[0].serviceBinary.path -ceq 'payload/cvr-2.5.8/clash-verge-service.exe' -and $record.cvrServiceInstallHelpers[0].serviceBinary.sha256 -ceq $recoveryServiceSha -and $record.cvrServiceInstallHelpers[0].serviceBinary.size -eq $recoveryServiceBytes.Length) 'Recovery service binary is not staged beside its pinned helper.'
    Assert-StageTest ($record.cvrServiceInstallHelpers[1].serviceBinary.path -ceq 'payload/cvr-2.5.10/clash-verge-service.exe' -and $record.cvrServiceInstallHelpers[1].serviceBinary.sha256 -ceq $updateServiceSha -and $record.cvrServiceInstallHelpers[1].serviceBinary.size -eq $updateServiceBytes.Length) 'Update service binary is not staged beside its pinned helper.'
    Assert-StageTest ($record.serviceIpcLicense.sha256 -ceq $licenseSha -and $record.serviceIpcLicense.sourceSha256 -ceq $sourceLicenseSha -and $record.provenanceFile.path -ceq 'provenance/cvr-service-install-helpers.json') 'Service IPC license or provenance document is not externally bound.'
    Assert-StageTest (@($record.cvrServiceInstallHelpers).Count -eq 2) 'Stage record omitted provenance for both Service IPC helpers.'

    $archive = [IO.Compression.ZipFile]::OpenRead($goodOutput)
    try {
        $manifestEntry = $archive.GetEntry('source-manifest.json')
        Assert-StageTest ($null -ne $manifestEntry) 'Stage archive has no schema-1 manifest.'
        $manifestBytes = Read-ZipEntryBytes $manifestEntry
        $manifestSha = Get-StageBytesSha256 $manifestBytes
        Assert-StageTest ($manifestSha -ceq $record.sourceManifest.sha256) 'External manifest digest does not pin archive bytes.'
        $manifest = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($manifestBytes)) -ErrorAction Stop
        $provenanceEntry = $archive.GetEntry('provenance/cvr-service-install-helpers.json')
        Assert-StageTest ($null -ne $provenanceEntry) 'Stage archive has no helper provenance JSON.'
        $provenanceBytes = Read-ZipEntryBytes $provenanceEntry
        Assert-StageTest ((Get-StageBytesSha256 $provenanceBytes) -ceq $record.provenanceFile.sha256) 'Inner provenance bytes do not match the external stage record.'
        $provenance = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($provenanceBytes)) -ErrorAction Stop
        $innerHelpers = @($provenance.cvrServiceInstallHelpers)
        $externalHelpers = @($record.cvrServiceInstallHelpers)
        Assert-StageTest ($provenance.schemaVersion -eq 1 -and $innerHelpers.Count -eq 2 -and $externalHelpers.Count -eq 2) 'Inner or external helper provenance schema/count is wrong.'
        foreach ($version in @('2.5.8', '2.5.10')) {
            $innerMatches = @($innerHelpers | Where-Object { $_.version -ceq $version })
            $externalMatches = @($externalHelpers | Where-Object { $_.version -ceq $version })
            Assert-StageTest ($innerMatches.Count -eq 1 -and $externalMatches.Count -eq 1) ('Helper provenance omitted or duplicated CVR ' + $version)
            $innerHelper = $innerMatches[0]
            $externalHelper = $externalMatches[0]
            Assert-StageTest (
                $innerHelper.version -ceq $externalHelper.version -and
                $innerHelper.path -ceq $externalHelper.path -and
                $innerHelper.sha256 -ceq $externalHelper.sha256 -and
                $innerHelper.size -eq $externalHelper.size -and
                $innerHelper.serviceBinary.path -ceq $externalHelper.serviceBinary.path -and
                $innerHelper.serviceBinary.sha256 -ceq $externalHelper.serviceBinary.sha256 -and
                $innerHelper.serviceBinary.size -eq $externalHelper.serviceBinary.size -and
                $innerHelper.installer.path -ceq $externalHelper.installer.path -and
                $innerHelper.installer.sha256 -ceq $externalHelper.installer.sha256 -and
                $innerHelper.installer.size -eq $externalHelper.installer.size -and
                $innerHelper.installer.tag -ceq $externalHelper.installer.tag -and
                $innerHelper.installer.releaseId -eq $externalHelper.installer.releaseId -and
                $innerHelper.installer.assetId -eq $externalHelper.installer.assetId -and
                $innerHelper.serviceIpc.repository -ceq $externalHelper.serviceIpc.repository -and
                $innerHelper.serviceIpc.tag -ceq $externalHelper.serviceIpc.tag -and
                $innerHelper.serviceIpc.sourceCommit -ceq $externalHelper.serviceIpc.sourceCommit -and
                $innerHelper.serviceIpc.asset.id -eq $externalHelper.serviceIpc.asset.id -and
                $innerHelper.serviceIpc.asset.name -ceq $externalHelper.serviceIpc.asset.name -and
                $innerHelper.serviceIpc.asset.size -eq $externalHelper.serviceIpc.asset.size -and
                $innerHelper.serviceIpc.asset.sha256 -ceq $externalHelper.serviceIpc.asset.sha256 -and
                $innerHelper.serviceIpc.asset.url -ceq $externalHelper.serviceIpc.asset.url -and
                $innerHelper.serviceIpc.helper.file -ceq $externalHelper.serviceIpc.helper.file -and
                $innerHelper.serviceIpc.helper.size -eq $externalHelper.serviceIpc.helper.size -and
                $innerHelper.serviceIpc.helper.sha256 -ceq $externalHelper.serviceIpc.helper.sha256
            ) ('Inner and external provenance differ for CVR ' + $version)
        }
        Assert-StageTest (
            $provenance.serviceIpcLicense.path -ceq $record.serviceIpcLicense.path -and
            $provenance.serviceIpcLicense.sha256 -ceq $record.serviceIpcLicense.sha256 -and
            $provenance.serviceIpcLicense.size -eq $record.serviceIpcLicense.size -and
            $provenance.serviceIpcLicense.repository -ceq $record.serviceIpcLicense.repository -and
            $provenance.serviceIpcLicense.sourcePath -ceq $record.serviceIpcLicense.sourcePath -and
            $provenance.serviceIpcLicense.sourceCommit -ceq $record.serviceIpcLicense.sourceCommit -and
            $provenance.serviceIpcLicense.sourceSha256 -ceq $record.serviceIpcLicense.sourceSha256 -and
            $provenance.serviceIpcLicense.archive.id -eq $record.serviceIpcLicense.archive.id -and
            $provenance.serviceIpcLicense.archive.name -ceq $record.serviceIpcLicense.archive.name -and
            $provenance.serviceIpcLicense.archive.size -eq $record.serviceIpcLicense.archive.size -and
            $provenance.serviceIpcLicense.archive.sha256 -ceq $record.serviceIpcLicense.archive.sha256 -and
            $provenance.serviceIpcLicense.archive.url -ceq $record.serviceIpcLicense.archive.url
        ) 'Inner and external Service IPC license records differ.'

        Assert-StageTest ($manifest.schemaVersion -eq 1 -and @($manifest.files).Count -eq 24) 'Source manifest schema or file count is wrong.'
        $expectedFiles = @($sourceNames)
        $expectedFiles += @(
            'payload/verge-mihomo.exe',
            'payload/Clash.Verge_2.5.8_x64-setup.exe',
            'payload/Clash.Verge_2.5.10_x64-setup.exe',
            'payload/cvr-2.5.8/clash-verge-service-install.exe',
            'payload/cvr-2.5.10/clash-verge-service-install.exe',
            'payload/cvr-2.5.8/clash-verge-service.exe',
            'payload/cvr-2.5.10/clash-verge-service.exe',
            'licenses/clash-verge-service-ipc/LICENSE',
            'provenance/cvr-service-install-helpers.json'
        )
        $expectedFiles = @($expectedFiles | Sort-Object)
        $actualFiles = @($manifest.files | ForEach-Object { [string]$_.path } | Sort-Object)
        Assert-StageTest (($actualFiles -join ([string][char]10)) -ceq ($expectedFiles -join ([string][char]10))) 'Stage manifest does not contain the explicit RC11 file allowlist.'
        Assert-StageTest (-not (@($manifest.files | Where-Object { $_.path -ceq 'source-manifest.json' }).Count)) 'Source manifest recursively lists itself.'
        foreach ($entry in @($manifest.files)) {
            Assert-StageTest ($entry.path -notmatch '(^/|\\|:|(^|/)\.\.?(/|$))') 'Source manifest contains an unsafe path.'
            $zipEntry = $archive.GetEntry([string]$entry.path)
            Assert-StageTest ($null -ne $zipEntry) 'A source manifest file is missing from the package.'
            $sizeProperty = $entry.PSObject.Properties['size']
            Assert-StageTest ($null -ne $sizeProperty -and [long]$sizeProperty.Value -eq [long]$zipEntry.Length) 'A packaged stage file size does not match its manifest.'
            Assert-StageTest ((Get-StageBytesSha256 (Read-ZipEntryBytes $zipEntry)) -ceq [string]$entry.sha256) 'A packaged stage file does not match its manifest.'
        }
        $actualOrder = @($archive.Entries | ForEach-Object { [string]$_.FullName })
        $expectedOrder = @('source-manifest.json') + @($manifest.files | ForEach-Object { [string]$_.path })
        Assert-StageTest (($actualOrder -join ([string][char]10)) -ceq ($expectedOrder -join ([string][char]10))) 'Stage archive has missing, unlisted, or non-canonical ordered entries.'
        foreach ($zipEntry in $archive.Entries) {
            Assert-StageTest ([long]$zipEntry.CompressedLength -eq [long]$zipEntry.Length) 'Stage ZIP entry was compressed instead of stored.'
            Assert-StageTest ($zipEntry.LastWriteTime.DateTime.ToString('yyyy-MM-ddTHH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) -ceq '1980-01-01T00:00:00') 'Stage ZIP entry timestamp is not canonical.'
        }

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
        $binding = Get-CvrIdlePackageStageBinding -StageRoot $expectedRoot -ExpectedStageRoot $expectedRoot -ExpectedPackageManifestSha256 $manifestSha
        Assert-StageTest ($binding.SourceManifestSha256 -ceq $manifestSha -and $binding.OpenFiles.Count -eq 25) 'Verified package did not bind all listed files.'
        foreach ($handle in $binding.OpenFiles) { $handle.Dispose() }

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
    [IO.File]::WriteAllText($badDependencyBuildPath, (ConvertTo-Json -InputObject $badDependencyBuild -Depth 8), [Text.UTF8Encoding]::new($false))
    $badDependencyZip = Join-Path (Join-Path $tempRoot 'reject-dependency-pin') 'RC11-WINDOWS-STAGE.zip'
    $badDependencyRecord = Join-Path (Join-Path $tempRoot 'reject-dependency-pin') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $badDependencyBuildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $badDependencyZip $badDependencyRecord 'wrong dependency pin' 'reject-dependency-pin' 'source build dependency pins mismatch'

    $wrongSourceSha = if ($sourceSha[0] -ceq '0') { '1' + $sourceSha.Substring(1) } else { '0' + $sourceSha.Substring(1) }
    $wrongSourceZip = Join-Path (Join-Path $tempRoot 'reject-source-sha') 'RC11-WINDOWS-STAGE.zip'
    $wrongSourceRecord = Join-Path (Join-Path $tempRoot 'reject-source-sha') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $wrongSourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $wrongSourceZip $wrongSourceRecord 'source SHA mismatch' 'reject-source-sha' 'source checkout does not match the reviewed SHA'

    $swappedIpcZip = Join-Path (Join-Path $tempRoot 'reject-swapped-ipc') 'RC11-WINDOWS-STAGE.zip'
    $swappedIpcRecord = Join-Path (Join-Path $tempRoot 'reject-swapped-ipc') 'record.json'
    $originalRecoveryIpcArchivePath = $script:recoveryIpcArchivePath
    $originalUpdateIpcArchivePath = $script:updateIpcArchivePath
    try {
        $script:recoveryIpcArchivePath = $originalUpdateIpcArchivePath
        $script:updateIpcArchivePath = $originalRecoveryIpcArchivePath
        Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $swappedIpcZip $swappedIpcRecord 'swapped Service IPC archives' 'reject-swapped-ipc' 'Service IPC archive does not match its release asset pin'
    } finally {
        $script:recoveryIpcArchivePath = $originalRecoveryIpcArchivePath
        $script:updateIpcArchivePath = $originalUpdateIpcArchivePath
    }

    $missingBinaryArchivePath = Join-Path $tempRoot 'missing-service-binary-ipc.zip'
    Write-TestZip $missingBinaryArchivePath @{
        'bin/clash-verge-service-install.exe' = $recoveryHelperBytes
        'LICENSE' = $licenseBytes
    }
    $missingBinaryInputsPath = Join-Path $tempRoot 'missing-service-binary-inputs.json'
    $missingBinaryInputs = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($inputsPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    $missingRecoveryPin = @($missingBinaryInputs.releases | Where-Object { $_.version -ceq '2.5.8' })[0].serviceInstallHelperProvenance.asset
    $missingRecoveryPin.size = (Get-Item -LiteralPath $missingBinaryArchivePath).Length
    $missingRecoveryPin.sha256 = (Get-FileHash -LiteralPath $missingBinaryArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($missingBinaryInputsPath, (ConvertTo-Json -InputObject $missingBinaryInputs -Depth 10), [Text.UTF8Encoding]::new($false))
    $missingBinaryOutput = Join-Path (Join-Path $tempRoot 'reject-companion-binary') 'RC11-WINDOWS-STAGE.zip'
    $missingBinaryRecord = Join-Path (Join-Path $tempRoot 'reject-companion-binary') 'record.json'
    $savedRecoveryIpcArchivePath = $script:recoveryIpcArchivePath
    try {
        $script:recoveryIpcArchivePath = $missingBinaryArchivePath
        Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $missingBinaryInputsPath $corePath $coreSha $recoveryPath $updatePath $missingBinaryOutput $missingBinaryRecord 'missing Service IPC companion service binary' 'reject-companion-binary' 'Service IPC archive helper, companion service binary or LICENSE entry is ambiguous'
    } finally { $script:recoveryIpcArchivePath = $savedRecoveryIpcArchivePath }


    $wrongHelperArchivePath = Join-Path $tempRoot 'wrong-helper-ipc.zip'
    $wrongRecoveryHelperBytes = [Text.Encoding]::UTF8.GetBytes('wrong-v2.7.6-helper')
    Write-TestZip $wrongHelperArchivePath @{
        'bin/clash-verge-service-install.exe' = $wrongRecoveryHelperBytes
        'bin/clash-verge-service.exe' = $recoveryServiceBytes
        'LICENSE' = $licenseBytes
    }
    $wrongHelperInputsPath = Join-Path $tempRoot 'wrong-helper-inputs.json'
    $wrongHelperInputs = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($inputsPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    $wrongHelperAsset = @($wrongHelperInputs.releases | Where-Object { $_.version -ceq '2.5.8' })[0].serviceInstallHelperProvenance.asset
    $wrongHelperAsset.size = (Get-Item -LiteralPath $wrongHelperArchivePath).Length
    $wrongHelperAsset.sha256 = (Get-FileHash -LiteralPath $wrongHelperArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($wrongHelperInputsPath, (ConvertTo-Json -InputObject $wrongHelperInputs -Depth 10), [Text.UTF8Encoding]::new($false))
    $wrongHelperOutput = Join-Path (Join-Path $tempRoot 'reject-helper-bytes') 'RC11-WINDOWS-STAGE.zip'
    $wrongHelperRecord = Join-Path (Join-Path $tempRoot 'reject-helper-bytes') 'record.json'
    $savedRecoveryIpcArchivePath = $script:recoveryIpcArchivePath
    try {
        $script:recoveryIpcArchivePath = $wrongHelperArchivePath
        Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $wrongHelperInputsPath $corePath $coreSha $recoveryPath $updatePath $wrongHelperOutput $wrongHelperRecord 'wrong Service IPC helper bytes' 'reject-helper-bytes' 'Service IPC archive helper bytes do not match the pin'
    } finally { $script:recoveryIpcArchivePath = $savedRecoveryIpcArchivePath }

    $badIdentityInputsPath = Join-Path $tempRoot 'wrong-service-ipc-identity.json'
    $badIdentityInputs = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($inputsPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    $badIdentityInputs.releases[0].serviceInstallHelperProvenance.tag = 'v2.7.7'
    [IO.File]::WriteAllText($badIdentityInputsPath, (ConvertTo-Json -InputObject $badIdentityInputs -Depth 10), [Text.UTF8Encoding]::new($false))
    $badIdentityOutput = Join-Path (Join-Path $tempRoot 'reject-source-identity') 'RC11-WINDOWS-STAGE.zip'
    $badIdentityRecord = Join-Path (Join-Path $tempRoot 'reject-source-identity') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $badIdentityInputsPath $corePath $coreSha $recoveryPath $updatePath $badIdentityOutput $badIdentityRecord 'mismatched Service IPC version/tag identity' 'reject-source-identity' 'Service IPC source identity mismatch'

    $badLicenseInputsPath = Join-Path $tempRoot 'wrong-service-ipc-source-license.json'
    $badLicenseInputs = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($inputsPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
    $badLicenseInputs.serviceIpcLicense.sourceSha256 = if ($sourceLicenseSha[0] -ceq '0') { '1' + $sourceLicenseSha.Substring(1) } else { '0' + $sourceLicenseSha.Substring(1) }
    [IO.File]::WriteAllText($badLicenseInputsPath, (ConvertTo-Json -InputObject $badLicenseInputs -Depth 10), [Text.UTF8Encoding]::new($false))
    $wrongLicenseZip = Join-Path (Join-Path $tempRoot 'reject-license-digest') 'RC11-WINDOWS-STAGE.zip'
    $wrongLicenseRecord = Join-Path (Join-Path $tempRoot 'reject-license-digest') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $badLicenseInputsPath $corePath $coreSha $recoveryPath $updatePath $wrongLicenseZip $wrongLicenseRecord 'wrong Service IPC source LICENSE digest' 'reject-license-digest' 'Service IPC LICENSE differs from the pinned source'

    $sourceTamperPath = Join-Path $syntheticSource 'tools\network-lab\windows_idle_preflight.ps1'
    $sourceTamperOriginalBytes = [IO.File]::ReadAllBytes($sourceTamperPath)
    try {
        [IO.File]::AppendAllText($sourceTamperPath, 'uncommitted source bytes', [Text.UTF8Encoding]::new($false))
        $sourceTamperZip = Join-Path (Join-Path $tempRoot 'reject-source-bytes') 'RC11-WINDOWS-STAGE.zip'
        $sourceTamperRecord = Join-Path (Join-Path $tempRoot 'reject-source-bytes') 'record.json'
        Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $recoveryPath $updatePath $sourceTamperZip $sourceTamperRecord 'source bytes differing from exact commit' 'reject-source-bytes' 'stage source differs from its exact Git blob: tools/network-lab/windows_idle_preflight.ps1'
    } finally {
        [IO.File]::WriteAllBytes($sourceTamperPath, $sourceTamperOriginalBytes)
    }

    $badInstaller = Join-Path $tempRoot 'tampered-recovery.exe'
    [IO.File]::WriteAllBytes($badInstaller, [byte[]]@(1, 2, 3, 4))
    $wrongInstallerZip = Join-Path (Join-Path $tempRoot 'reject-recovery-installer') 'RC11-WINDOWS-STAGE.zip'
    $wrongInstallerRecord = Join-Path (Join-Path $tempRoot 'reject-recovery-installer') 'record.json'
    Assert-PackageRejected $packager $syntheticSource $sourceSha $buildPath $inputsPath $corePath $coreSha $badInstaller $updatePath $wrongInstallerZip $wrongInstallerRecord 'recovery installer mismatch' 'reject-recovery-installer' 'CVR 2.5.8 installer bytes do not match the release pin'

    if ($fixtureBehaviorFailures.Count -gt 0) { throw ('RC11 stage behavior checks failed: ' + (@($fixtureBehaviorFailures | Sort-Object -Unique) -join ',')) }
    $manifestAssemblyTest = Join-Path $SourceRoot 'tools\network-lab\test_rc11_manifest_assembly.py'
    $pythonPath = (Get-Command python.exe -ErrorAction Stop).Source
    & $pythonPath $manifestAssemblyTest --source-root $SourceRoot --synthetic-source $syntheticSource --source-sha $sourceSha --build-path $buildPath --inputs-path $inputsPath --core-path $corePath --stage-archive $goodOutput --stage-record $goodRecord --core-sha $coreSha --wasm-sha $wasmSha
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic RC11 release manifest behavior was not verified.' }
    Write-Host 'RC11 stage package, external pins, Windows protection, wrong-digest, tamper and identity negatives passed.'
} finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction Stop
}
