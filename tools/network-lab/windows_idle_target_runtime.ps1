# Shared, pin-checked runtime operations used by the packaged idle-target transaction.

function Initialize-CvrIdleTargetRuntime {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedCandidateGuiSha256,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedCandidateServiceExeSha256,
        [AllowEmptyCollection()][Collections.Generic.List[string]]$NativeFailures,
        [AllowEmptyCollection()][Collections.Generic.List[object]]$NativeIntervals,
        [AllowEmptyCollection()][Collections.Generic.List[object]]$PhaseBoundaries
    )
    Initialize-CvrRuntimeProcessContainment
    if ($null -eq $script:cvrRuntimeMutationBlocked) { $script:cvrRuntimeMutationBlocked = $false }
    $capture = $Context.Capture
    if (-not $capture -or -not $capture.installDirectory -or -not $capture.pinnedFiles -or
        -not $Context.ExpectedPins -or -not $Context.StageRoot) {
        throw 'Verified idle target runtime context is incomplete.'
    }
    $installDirectory = [IO.Path]::GetFullPath([string]$capture.installDirectory).TrimEnd([char]92)
    $allowedInstallDirs = @(
        (Join-Path $env:ProgramFiles 'Clash Verge'),
        (Join-Path $env:LOCALAPPDATA 'Clash Verge')
    ) | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd([char]92) }
    if ($allowedInstallDirs -notcontains $installDirectory) { throw 'Captured CVR install directory is outside the stock install allowlist.' }
    $localRoot = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetFullPath([string]$Context.StageRoot)) 'local'))
    if ([IO.Path]::GetDirectoryName($localRoot) -ine [IO.Path]::GetFullPath([string]$Context.StageRoot)) {
        throw 'Idle target backup root is outside the verified stage.'
    }
    $installerPaths = @{
        '2.5.8' = [string]$capture.pinnedFiles.recoveryInstaller
        '2.5.10' = [string]$capture.pinnedFiles.updateInstaller
    }
    foreach ($version in @('2.5.8','2.5.10')) {
        $path = [string]$installerPaths[$version]
        if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Pinned CVR $version installer is unavailable in the verified stage." }
    }
    foreach ($name in @('gui258','serviceExe258','programFilesCore','serviceCore','candidateCore','recoveryInstaller','recoveryHelper','updateInstaller','updateHelper')) {
        if (-not $Context.ExpectedPins.Contains($name) -or [string]$Context.ExpectedPins[$name] -notmatch '^[0-9a-f]{64}$') {
            throw 'Verified idle target runtime pin set is incomplete.'
        }
        $path = [string]$capture.pinnedFiles[$name]
        if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
            if ($name -in @('programFilesCore','serviceCore','gui258','serviceExe258')) { continue }
            throw "Pinned candidate input $name is unavailable in the verified stage."
        }
    }
    $script:uninstallRelative = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge'
    $script:productRelative = 'SOFTWARE\Clash Verge Rev\Clash Verge'
    $script:allowedInstallDirs = $allowedInstallDirs
    $script:serviceData = Join-Path $env:ProgramData 'clash-verge-service'
    $script:installDirectory = $installDirectory
    $script:installerPaths = $installerPaths
    $script:coreSha = [string]$Context.ExpectedPins.candidateCore
    $script:idleTargetRuntime = [PSCustomObject]@{
        Context = $Context
        CandidateGuiSha256 = $ExpectedCandidateGuiSha256.ToLowerInvariant()
        CandidateServiceExeSha256 = $ExpectedCandidateServiceExeSha256.ToLowerInvariant()
        BackupRoot = $localRoot
    }
    if ($null -eq $NativeFailures) { $NativeFailures = [Collections.Generic.List[string]]::new() }
    if ($null -eq $NativeIntervals) { $NativeIntervals = [Collections.Generic.List[object]]::new() }
    if ($null -eq $PhaseBoundaries) { $PhaseBoundaries = [Collections.Generic.List[object]]::new() }
    $script:nativeFailures = $NativeFailures
    $script:nativeIntervals = $NativeIntervals
    $script:phaseBoundaries = $PhaseBoundaries
    if ($null -eq $script:overlayIntervals) { $script:overlayIntervals = [Collections.Generic.List[object]]::new() }
    $script:legacyStateFixture = $null
    return [bool]$true
}
function Assert-NoCvrProcesses {
    foreach ($name in @('clash-verge', 'clash-verge-service', 'verge-mihomo', 'verge-mihomo-alpha')) {
        if (Get-Process -Name $name -ErrorAction SilentlyContinue) { throw "Unexpected CVR process is running: $name" }
    }
}

function Assert-NoService {
    if (Get-Service -Name 'clash_verge_service' -ErrorAction SilentlyContinue) { throw 'The CVR service is present where an absent service is required.' }
}

function Get-InstalledCvrDirectory {
    param([string]$ExpectedVersion)
    $records = @()
    foreach ($hive in @('HKLM:', 'HKCU:')) {
        $key = Join-Path $hive $script:uninstallRelative
        if (Test-Path -LiteralPath $key) { $records += Get-ItemProperty -LiteralPath $key }
    }
    if ($records.Count -ne 1 -or $records[0].DisplayName -ne 'Clash Verge') { throw "Expected one installed Clash Verge product record after $ExpectedVersion setup." }
    if ([string]$records[0].DisplayVersion -ne $ExpectedVersion) { throw "Expected CVR $ExpectedVersion; got $($records[0].DisplayVersion)." }
    $location = ([string]$records[0].InstallLocation).Trim([char]34)
    if (-not $location) { throw 'CVR installer did not register its install location.' }
    $fullPath = [IO.Path]::GetFullPath($location).TrimEnd([char]92)
    if ($script:allowedInstallDirs -notcontains $fullPath) { throw "Unexpected CVR install location: $fullPath" }
    $guiPath = Join-Path $fullPath 'clash-verge.exe'
    if (-not (Test-Path -LiteralPath $guiPath -PathType Leaf)) { throw 'Installed Clash Verge executable is missing.' }
    $expectedGuiSha = if ($script:idleTargetRuntime) {
        if ($ExpectedVersion -ceq '2.5.8') { [string]$script:idleTargetRuntime.Context.ExpectedPins.gui258 } else { [string]$script:idleTargetRuntime.CandidateGuiSha256 }
    } else {
        switch ($ExpectedVersion) {
            '2.5.8' { [string]$env:CVR_258_GUI_SHA256 }
            '2.5.10' { [string]$env:CVR_2510_GUI_SHA256 }
            default { throw "Unsupported pinned CVR GUI version: $ExpectedVersion." }
        }
    }
    if ($expectedGuiSha -notmatch '^[0-9a-f]{64}$') { throw "Invalid pinned CVR GUI SHA256 for $ExpectedVersion." }
    $installedGuiSha = (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($installedGuiSha -cne $expectedGuiSha.ToLowerInvariant()) { throw "Installed CVR GUI SHA256 mismatch after $ExpectedVersion." }
    return $fullPath
}

function Invoke-CvrInstaller {
    param([string]$Version, [string[]]$Arguments, [switch]$PreserveCorePair)
    return Invoke-CvrStateTransaction -Phase "CVR $Version installer" -HelperVersion $Version -InstallDirectory $script:installDirectory -PreserveCorePair:$PreserveCorePair -Action {
        Invoke-CvrInstallerAction -Version $Version -Arguments $Arguments
    }
}

function Invoke-CvrInstallerAction {
    param([ValidateSet('2.5.8','2.5.10')][string]$Version,[string[]]$Arguments)
    Assert-CvrRuntimeMutationAllowed
    $started = [DateTime]::UtcNow
    try {
        $role = "installer-$Version"
        $null = Invoke-CvrRuntimeJob -Role $role -InstallerArguments $Arguments
        Assert-CvrRuntimeMutationAllowed
        $directory = Get-InstalledCvrDirectory -ExpectedVersion $Version
        Assert-NoService
        Assert-NoCvrProcesses
        return $directory
    } finally {
        $script:phaseBoundaries.Add([PSCustomObject]@{ phase="installer-$Version"; startUtc=$started; endUtc=[DateTime]::UtcNow })
    }
}

function Get-CvrServiceInstallHelper {
    param([ValidateSet('2.5.8','2.5.10')][string]$Version)
    if ($script:idleTargetRuntime) {
        $pinName = if ($Version -ceq '2.5.8') { 'recoveryHelper' } else { 'updateHelper' }
        $expected = [string]$script:idleTargetRuntime.Context.ExpectedPins[$pinName]
        $path = [string]$script:idleTargetRuntime.Context.Capture.pinnedFiles[$pinName]
        $runtimeBound = $true
    } else {
        $release = @($script:manifest.releases | Where-Object { $_.version -ceq $Version })
        if ($release.Count -ne 1) { throw "Expected one pinned CVR $Version release." }
        $expected = [string]$release[0].serviceInstallHelperSha256
        if ($expected -notmatch '^[0-9a-f]{64}$') { throw "CVR $Version helper pin is missing or malformed." }
        $suffix = if ($Version -eq '2.5.8') { '258' } else { '2510' }
        $path = [Environment]::GetEnvironmentVariable("CVR_$($suffix)_SERVICE_INSTALL_HELPER_PATH")
        $envSha = [Environment]::GetEnvironmentVariable("CVR_$($suffix)_SERVICE_INSTALL_HELPER_SHA256")
        $runtimeBound = $false
    }
    if (-not $path -or [IO.Path]::GetFileName($path) -cne 'clash-verge-service-install.exe' -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "The extracted CVR $Version service-install helper is missing."
    }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $expected -or (-not $runtimeBound -and $envSha -cne $expected)) { throw "Extracted CVR $Version helper does not match its installer-derived pin." }
    return [PSCustomObject]@{ path=$path; sha256=$expected }
}

function Get-CvrCorePairPreimage {
    param([string]$InstallDirectory, [string]$BackupRoot)
    Assert-NoService
    Assert-NoCvrProcesses
    if (-not $BackupRoot) {
        if ($script:idleTargetRuntime) {
            $BackupRoot = [string]$script:idleTargetRuntime.BackupRoot
        } elseif (-not [string]::IsNullOrWhiteSpace([string]$env:STCVRC_STAGE_ROOT)) {
            $stageRoot = [IO.Path]::GetFullPath([string]$env:STCVRC_STAGE_ROOT)
            $BackupRoot = Join-Path $stageRoot 'local'
        } else {
            $BackupRoot = [string]$env:RUNNER_TEMP
        }
    }
    if (-not $BackupRoot -or -not (Test-Path -LiteralPath $BackupRoot -PathType Container)) { throw 'Protected core preimage backup root is unavailable.' }
    $targets = @(
        [PSCustomObject]@{ role='Program Files core'; backupLabel='program-files'; path=(Join-Path $InstallDirectory 'verge-mihomo.exe') },
        [PSCustomObject]@{ role='service core'; backupLabel='service'; path=(Join-Path $script:serviceData 'cores\verge-mihomo.exe') }
    )
    if ([IO.Path]::GetFullPath($targets[0].path) -ieq [IO.Path]::GetFullPath($targets[1].path)) { throw 'Program Files and service core paths are not separate.' }
    $records = foreach ($target in $targets) {
        if (-not (Test-Path -LiteralPath $target.path -PathType Leaf)) { throw "Missing $($target.role) before NSIS." }
        $path = [IO.Path]::GetFullPath($target.path)
        $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $acl = Get-Acl -LiteralPath $path
        $backup = Save-CvrCorePreimageBackup -Root $BackupRoot -Label $target.backupLabel -SourcePath $path -ExpectedSha256 $sha
        [PSCustomObject]@{
            role = $target.role
            path = $path
            pathPin = $path
            backup = $backup.backup
            backupPathPin = $backup.backupPathPin
            backupRoot = $backup.backupRoot
            backupSddl = $backup.backupSddl
            backupDirectorySddl = $backup.backupDirectorySddl
            sha256 = $sha
            sddl = $acl.Sddl
            acl = $acl
        }
    }
    return [PSCustomObject]@{ programFiles=$records[0]; service=$records[1] }
}

function Assert-CvrCorePairPreimage {
    param($Preimage, [string]$Phase)
    foreach ($entry in @($Preimage.programFiles, $Preimage.service)) {
        if (-not (Test-Path -LiteralPath $entry.path -PathType Leaf) -or
            (Get-FileHash -LiteralPath $entry.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.sha256 -or
            (Get-Acl -LiteralPath $entry.path).Sddl -cne $entry.sddl) {
            throw "CVR $Phase $($entry.role) preimage restore mismatch."
        }
    }
}

function Restore-CvrCorePairPreimage {
    param($Preimage, [ValidateSet('2.5.8','2.5.10')][string]$HelperVersion)
    Assert-CvrRuntimeMutationAllowed
    Assert-NoService
    Assert-NoCvrProcesses

    $null = Get-CvrCorePreimageBackupBytes -Entry $Preimage.programFiles -Role 'Program Files'
    $null = Get-CvrCorePreimageBackupBytes -Entry $Preimage.service -Role 'service'

    $failures = [Collections.Generic.List[string]]::new()
    try {
        Assert-CvrRuntimeMutationAllowed
        Restore-CvrCoreFilePreimage -Entry $Preimage.programFiles -Role 'Program Files'
    } catch {
        $failures.Add([string]$_.Exception.Message)
    }
    $serviceRestoreStage = 'helper lookup'
    $serviceRestoreDiagnostic = ''
    try {
        Assert-CvrRuntimeMutationAllowed
        $entry = $Preimage.service
        $serviceRestoreStage = 'service core preimage backup verification'
        $null = Get-CvrCorePreimageBackupBytes -Entry $entry -Role 'service'
        $serviceRestoreStage = 'helper lookup'
        $helper = Get-CvrServiceInstallHelper -Version $HelperVersion
        $serviceRestoreStage = 'helper core restore'
        $previousApprovedInputs = $script:approvedCoreHelperInputs
        $script:approvedCoreHelperInputs = @([PSCustomObject]@{ path=[string]$entry.backup; sha256=[string]$entry.sha256 })
        try {
            $null = Invoke-CvrRuntimeJob -Role "helper-$HelperVersion-core" -CorePath ([string]$entry.backup) -CoreSha256 ([string]$entry.sha256)
        } finally {
            $script:approvedCoreHelperInputs = $previousApprovedInputs
        }
        Assert-CvrRuntimeMutationAllowed
        $serviceRestoreStage = 'service core content verification'
        if (-not (Test-Path -LiteralPath $entry.path -PathType Leaf)) {
            $serviceRestoreDiagnostic = 'service core destination missing after helper'
            throw 'service core destination missing'
        }
        $restoredHash = (Get-FileHash -LiteralPath $entry.path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($restoredHash -cne $entry.sha256) {
            $serviceRestoreDiagnostic = 'service core SHA256 mismatch'
            throw 'service core hash mismatch'
        }
        $serviceRestoreStage = 'service core ACL restore'
        if ((Get-Acl -LiteralPath $entry.path).Sddl -cne $entry.sddl) {
            Assert-CvrRuntimeMutationAllowed
            Set-Acl -LiteralPath $entry.path -AclObject $entry.acl
        }
        $serviceRestoreStage = 'service core ACL verification'
        $restoredSddl = (Get-Acl -LiteralPath $entry.path).Sddl
        if ($restoredSddl -cne $entry.sddl) {
            $serviceRestoreDiagnostic = 'service core ACL mismatch'
            throw 'service core ACL mismatch'
        }
    } catch {
        $stopError = $_.Exception.GetBaseException()
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $stopError) { throw $stopError }
        if (-not $serviceRestoreDiagnostic) {
            $failure = [string]$_.Exception.Message
            $serviceRestoreDiagnostic = if ($failure -match '^service core preimage backup validation failed at ') {
                $failure
            } else {
                "$serviceRestoreStage failed"
            }
        }
        $detail = if ($serviceRestoreDiagnostic) { " ($serviceRestoreDiagnostic)" } else { '' }
        $failures.Add("service core preimage restore failed at $serviceRestoreStage$detail")
    }
    if ($failures.Count) { throw "CVR core rollback was incomplete: $($failures -join '; ')." }
    Assert-CvrRuntimeMutationAllowed
    Assert-CvrCorePairPreimage -Preimage $Preimage -Phase 'rollback'
}
function Invoke-CvrOverlayReinstall {
    param([string]$InstallDirectory)
    return Invoke-CvrStateTransaction -Phase 'CVR 2.5.10 overlay' -HelperVersion '2.5.10' -InstallDirectory $InstallDirectory -PreserveCorePair -Action {
        Invoke-CvrOverlayReinstallAction -InstallDirectory $InstallDirectory
    }
}

function Invoke-CvrOverlayReinstallAction {
    param([string]$InstallDirectory)
    Assert-CvrRuntimeMutationAllowed
    $started = [DateTime]::UtcNow
    $guiPath = Join-Path $InstallDirectory 'clash-verge.exe'
    $guiJob = $null
    $installerJob = $null
    $overlayInterval = $null
    $actionFailure = $null
    $cleanupFailures = [Collections.Generic.List[System.Exception]]::new()
    try {
        try {
            if (-not (Test-Path -LiteralPath $guiPath -PathType Leaf)) { throw 'Pinned CVR 2.5.10 GUI is missing before overlay.' }
            $expectedGuiSha = if ($script:idleTargetRuntime) { [string]$script:idleTargetRuntime.CandidateGuiSha256 } else { [string]$env:CVR_2510_GUI_SHA256 }
            $expectedGuiSha = $expectedGuiSha.ToLowerInvariant()
            $actualGuiSha = (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($expectedGuiSha.Length -ne 64 -or $expectedGuiSha -notmatch '^[0-9a-f]+$' -or $actualGuiSha -ne $expectedGuiSha) {
                throw 'Pinned CVR 2.5.10 GUI SHA256 mismatch before overlay.'
            }

            $overlayInterval = [PSCustomObject]@{ phase='overlay'; startUtc=$started; endUtc=[DateTime]::MaxValue }
            $script:overlayIntervals.Add($overlayInterval)
            $guiJob = Start-CvrRuntimeJob -Role 'overlay-gui-2.5.10'
            $guiBefore = Get-CvrNativeJobProcessSnapshot -NativeProcess $guiJob
            if ($guiBefore.RootExited) { throw 'Pinned CVR GUI process exited before overlay started.' }

            $installerJob = Start-CvrRuntimeJob -Role 'installer-2.5.10' -InstallerArguments @('/S','/P','/UPDATE','/NS')
            $installerResult = Complete-CvrRuntimeJob -Process $installerJob
            $guiAfter = Get-CvrNativeJobProcessSnapshot -NativeProcess $guiJob
            if (-not $guiAfter.RootExited) { throw 'Expected the pinned CVR GUI process to exit during overlay.' }
            $guiExitUtc = $guiAfter.RootExitUtc
            if ($guiExitUtc -eq [DateTime]::MinValue -or
                $guiExitUtc -lt $installerResult.StartedUtc -or
                $guiExitUtc -ge $installerResult.RootExitUtc) {
                throw 'Expected the pinned CVR GUI process to exit while the overlay installer was running.'
            }
            $guiResult = Complete-CvrRuntimeJob -Process $guiJob
            if (-not $guiResult.TreeStopped) {
                Set-CvrRuntimeStopUnconfirmed
                throw 'Pinned CVR GUI process tree stop was not proven after overlay.'
            }
            if ($guiResult.TimedOut -or $guiResult.FailureReason -cne 'none') {
                throw 'Pinned CVR GUI descendants did not finish within the fixed overlay cleanup bound.'
            }

            $verifiedDirectory = Get-InstalledCvrDirectory -ExpectedVersion '2.5.10'
            if ($verifiedDirectory -ne $InstallDirectory) { throw 'CVR 2.5.10 overlay changed the install directory.' }
            Assert-NoService
            Assert-NoCvrProcesses
            Write-Host 'CVR 2.5.10 overlay completed while the pinned GUI process was running; app exited and installer identity remained valid.'
        } catch {
            $actionFailure = $_.Exception
        }

        foreach ($ownedProcess in @($installerJob,$guiJob)) {
            if ($ownedProcess) {
                try { Close-CvrRuntimeJob -Process $ownedProcess }
                catch { $cleanupFailures.Add($_.Exception) }
            }
        }
        Resolve-CvrRuntimeJobFailure -ActionFailure $actionFailure -CleanupFailures $cleanupFailures
    } finally {
        if ($overlayInterval) { $overlayInterval.endUtc = [DateTime]::UtcNow }
        $script:phaseBoundaries.Add([PSCustomObject]@{ phase='overlay-reinstall'; startUtc=$started; endUtc=[DateTime]::UtcNow })
    }
}
function Install-CandidateCore {
    param(
        [string]$InstallDirectory,
        [string]$Phase,
        [ValidateSet('2.5.8','2.5.10')][string]$HelperVersion,
        [string]$CorePath,
        [string]$ExpectedSha256
    )
    Assert-CvrRuntimeMutationAllowed
    if (-not $CorePath) { $CorePath = $env:CUSTOM_CORE }
    if (-not $ExpectedSha256) { $ExpectedSha256 = $coreSha }
    if ($ExpectedSha256 -notmatch '^[0-9a-f]{64}$' -or
        -not (Test-Path -LiteralPath $CorePath -PathType Leaf) -or
        (Get-FileHash -LiteralPath $CorePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha256) {
        throw "CVR $Phase candidate core source does not match its pinned SHA."
    }
    $started = [DateTime]::UtcNow
    try {
        $installedCore = Join-Path $InstallDirectory 'verge-mihomo.exe'
        if (-not (Test-Path -LiteralPath $installedCore -PathType Leaf)) { throw "CVR $Phase core path is missing." }
        Copy-Item -LiteralPath $CorePath -Destination $installedCore -Force
        if ((Get-FileHash -LiteralPath $installedCore -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha256) {
            throw "Pinned candidate core was not restored after $Phase."
        }
        $helpers = @(Get-ChildItem -LiteralPath $InstallDirectory -Recurse -File -Filter 'clash-verge-service-install.exe')
        if ($helpers.Count -ne 1) { throw "Expected one service core-staging helper after $Phase; found $($helpers.Count)." }
        $helperPin = Get-CvrServiceInstallHelper -Version $HelperVersion
        if ((Get-FileHash -LiteralPath $helpers[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $helperPin.sha256) {
            throw "Installed CVR $HelperVersion service helper does not match its extracted installer pin."
        }
        Assert-CvrRuntimeMutationAllowed
        $null = Invoke-CvrRuntimeJob -Role "helper-$HelperVersion-core" -CorePath $CorePath -CoreSha256 $ExpectedSha256
        $stagedCore = Join-Path $serviceData 'cores\verge-mihomo.exe'
        if (-not (Test-Path -LiteralPath $stagedCore -PathType Leaf) -or
            (Get-FileHash -LiteralPath $stagedCore -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedSha256) {
            throw "Service helper did not stage the pinned candidate core after $Phase."
        }
    } finally {
        $script:phaseBoundaries.Add([PSCustomObject]@{ phase="stage-core-$Phase"; startUtc=$started; endUtc=[DateTime]::UtcNow })
    }
}
function Get-CvrIdleBaselineObservation {
    param(
        [ValidateSet('2.5.8','2.5.10')][string]$Version,
        [string]$InstallDirectory,
        [object]$CoreShouldBeRunning,
        [string]$ExpectedProgramFilesCoreSha256,
        [string]$ExpectedServiceCoreSha256
    )
    if ($script:idleTargetRuntime) {
        $expectedGuiSha = if ($Version -ceq '2.5.8') { [string]$script:idleTargetRuntime.Context.ExpectedPins.gui258 } else { [string]$script:idleTargetRuntime.CandidateGuiSha256 }
        $expectedServiceExeSha = if ($Version -ceq '2.5.8') { [string]$script:idleTargetRuntime.Context.ExpectedPins.serviceExe258 } else { [string]$script:idleTargetRuntime.CandidateServiceExeSha256 }
    } else {
        $expectedGuiSha = if ($Version -eq '2.5.8') { [string]$env:CVR_258_GUI_SHA256 } else { [string]$env:CVR_2510_GUI_SHA256 }
        $expectedServiceExeSha = if ($Version -eq '2.5.8') { [string]$env:CVR_258_SERVICE_SHA256 } else { [string]$env:CVR_2510_SERVICE_SHA256 }
    }
    if ($expectedGuiSha -notmatch '^[0-9a-f]{64}$' -or $expectedServiceExeSha -notmatch '^[0-9a-f]{64}$') { throw 'Idle baseline GUI or service executable pin is malformed.' }

    $guiPath = [IO.Path]::GetFullPath((Join-Path $InstallDirectory 'clash-verge.exe'))
    $programFilesCore = [IO.Path]::GetFullPath((Join-Path $InstallDirectory 'verge-mihomo.exe'))
    $serviceCore = [IO.Path]::GetFullPath((Join-Path $script:serviceData 'cores\verge-mihomo.exe'))
    $serviceExe = [IO.Path]::GetFullPath((Join-Path $script:serviceData 'bin\clash-verge-service.exe'))
    if (-not (Test-Path -LiteralPath $guiPath -PathType Leaf) -or
        (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedGuiSha.ToLowerInvariant()) {
        throw 'Idle baseline GUI SHA256 mismatch.'
    }
    if (-not (Test-Path -LiteralPath $programFilesCore -PathType Leaf) -or -not (Test-Path -LiteralPath $serviceCore -PathType Leaf)) { throw 'Idle baseline core path is missing.' }

    $serviceRecord = Get-CimInstance Win32_Service -Filter "Name='clash_verge_service'" -ErrorAction Stop
    $serviceStatus = if ($serviceRecord) { [string]$serviceRecord.State } else { 'Missing' }
    $servicePid = if ($serviceRecord) { [int]$serviceRecord.ProcessId } else { 0 }
    if ($serviceRecord -and ($serviceStatus -cne 'Running' -or $servicePid -le 0)) { throw 'Idle baseline service process identity is unavailable.' }
    if ($serviceRecord) {
        $serviceExeProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$servicePid" -ErrorAction Stop
        if (-not $serviceExeProcess -or -not $serviceExeProcess.ExecutablePath -or
            [IO.Path]::GetFullPath([string]$serviceExeProcess.ExecutablePath) -ine $serviceExe -or
            (Get-FileHash -LiteralPath $serviceExe -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedServiceExeSha.ToLowerInvariant()) {
            throw 'Idle baseline service executable identity mismatch.'
        }
    }

    $programFilesCoreDirectory = [IO.Path]::GetDirectoryName($programFilesCore)
    $serviceCoreDirectory = [IO.Path]::GetDirectoryName($serviceCore)
    $allProcesses = @(Get-CimInstance Win32_Process -Filter "Name='clash-verge.exe' OR Name='clash-verge-service.exe' OR Name='verge-mihomo.exe' OR Name='verge-mihomo-alpha.exe'" -ErrorAction Stop)
    $guiIds = @()
    $coreIds = @()
    foreach ($process in $allProcesses) {
        if (-not $process.ExecutablePath) { throw 'Idle baseline CVR process path is unavailable.' }
        $processPath = [IO.Path]::GetFullPath([string]$process.ExecutablePath)
        if ($process.Name -ieq 'clash-verge.exe') {
            if ($processPath -ine $guiPath) { throw 'Idle baseline found an unowned GUI process.' }
            $guiIds += [int]$process.ProcessId
        } elseif ($process.Name -ieq 'clash-verge-service.exe') {
            if (-not $serviceRecord -or [int]$process.ProcessId -ne $servicePid -or $processPath -ine $serviceExe) { throw 'Idle baseline found an unowned service process.' }
        } elseif ($process.Name -ieq 'verge-mihomo.exe' -or $process.Name -ieq 'verge-mihomo-alpha.exe') {
            $processDirectory = [IO.Path]::GetDirectoryName($processPath)
            if ($processDirectory -ine $programFilesCoreDirectory -and $processDirectory -ine $serviceCoreDirectory) { throw 'Idle baseline found an unowned core process.' }
            $coreIds += [int]$process.ProcessId
        } else {
            throw 'Idle baseline found an unrecognized CVR process.'
        }
    }

    $listenerIds = @(
        Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object { $coreIds -contains [int]$_.OwningProcess } |
            Select-Object -ExpandProperty OwningProcess -Unique |
            ForEach-Object { [int]$_ }
    )
    return @{
        CoreShouldBeRunning = $CoreShouldBeRunning
        OwnedGuiProcessIds = [int[]]$guiIds
        OwnedCoreProcessIds = [int[]]$coreIds
        ControllerListening = [bool]($listenerIds.Count -gt 0)
        OwnedListenerProcessIds = [int[]]$listenerIds
        ServiceStatus = $serviceStatus
        ExpectedProgramFilesCoreSha256 = $ExpectedProgramFilesCoreSha256
        ObservedProgramFilesCoreSha256 = (Get-FileHash -LiteralPath $programFilesCore -Algorithm SHA256).Hash.ToLowerInvariant()
        ExpectedServiceCoreSha256 = $ExpectedServiceCoreSha256
        ObservedServiceCoreSha256 = (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

function Install-CvrIdleService {
    param(
        [ValidateSet('2.5.8','2.5.10')][string]$Version,
        [string]$InstallDirectory,
        [object]$ProgramFilesEntry,
        [object]$CoreEntry,
        [object]$CoreShouldBeRunning
    )
    Assert-CvrRuntimeMutationAllowed
    if (-not (Test-Path -LiteralPath $ProgramFilesEntry.path -PathType Leaf) -or
        (Get-FileHash -LiteralPath $ProgramFilesEntry.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$ProgramFilesEntry.sha256 -or
        (Get-Acl -LiteralPath $ProgramFilesEntry.path).Sddl -cne [string]$ProgramFilesEntry.sddl) {
        throw 'Idle Program Files core preimage SHA256 or ACL mismatch.'
    }
    if ([IO.Path]::GetFileName([string]$CoreEntry.backup) -cne 'verge-mihomo.exe' -or
        -not (Test-Path -LiteralPath $CoreEntry.backup -PathType Leaf) -or
        (Get-FileHash -LiteralPath $CoreEntry.backup -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$CoreEntry.sha256) {
        throw 'Idle service core preimage basename or SHA256 mismatch.'
    }
    if (Get-Service -Name 'clash_verge_service' -ErrorAction SilentlyContinue) {
        throw 'Refusing to replace a preexisting CVR service during idle capture.'
    }
    $helper = Get-CvrServiceInstallHelper -Version $Version
    Assert-CvrRuntimeMutationAllowed
    $capturedServiceIntent = $script:idleTargetRuntime.Context.Capture.rollbackState.serviceIntent
    $serviceOwnerSid = [string]$script:idleTargetRuntime.Context.Capture.rollbackState.observer.ownerSid
    if ($null -eq $capturedServiceIntent -or $CoreShouldBeRunning -isnot [bool] -or
        [bool]$CoreShouldBeRunning -cne [bool]$capturedServiceIntent.coreShouldBeRunning) {
        throw 'Captured idle service intent is invalid.'
    }
    $previousApprovedInputs = $script:approvedCoreHelperInputs
    $script:approvedCoreHelperInputs = @([PSCustomObject]@{ path=[string]$CoreEntry.backup; sha256=[string]$CoreEntry.sha256 })
    try {
        $serviceAction = {
            $null = Invoke-CvrRuntimeJob -Role "helper-$Version-service" -CorePath ([string]$CoreEntry.backup) -CoreSha256 ([string]$CoreEntry.sha256)
        }.GetNewClosure()
        $serviceGuardArguments = @{
            ServiceDataRoot = [string]$script:serviceData
            ExpectedOwnerSid = $serviceOwnerSid
            CapturedIntent = $capturedServiceIntent
            Action = $serviceAction
        }
        $null = Invoke-CvrIdleServiceActionWithStateGuard @serviceGuardArguments
    } finally {
        $script:approvedCoreHelperInputs = $previousApprovedInputs
    }
    Assert-CvrRuntimeMutationAllowed

    $serviceCore = Join-Path $serviceData 'cores\verge-mihomo.exe'
    if (-not (Test-Path -LiteralPath $serviceCore -PathType Leaf) -or
        (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$CoreEntry.sha256) {
        throw 'Pinned helper did not publish the idle service core bytes.'
    }
    if ((Get-Acl -LiteralPath $serviceCore).Sddl -cne [string]$CoreEntry.sddl) {
        Assert-CvrRuntimeMutationAllowed
        Set-Acl -LiteralPath $serviceCore -AclObject $CoreEntry.acl
    }
    if ((Get-Acl -LiteralPath $serviceCore).Sddl -cne [string]$CoreEntry.sddl) {
        throw 'Idle service core ACL did not match the captured preimage.'
    }

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $service = $null
    do {
        $service = Get-Service -Name 'clash_verge_service' -ErrorAction SilentlyContinue
        if ($service -and $service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) { break }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    if (-not $service -or $service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
        throw "Pinned CVR $Version helper did not leave the idle service Running."
    }
    if ((Get-FileHash -LiteralPath $ProgramFilesEntry.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$ProgramFilesEntry.sha256 -or
        (Get-Acl -LiteralPath $ProgramFilesEntry.path).Sddl -cne [string]$ProgramFilesEntry.sddl) {
        throw 'Idle helper changed the captured Program Files core SHA256 or ACL.'
    }
    return (Get-CvrIdleBaselineObservation -Version $Version -InstallDirectory $InstallDirectory -CoreShouldBeRunning ([bool]$capturedServiceIntent.coreShouldBeRunning) -ExpectedProgramFilesCoreSha256 ([string]$ProgramFilesEntry.sha256) -ExpectedServiceCoreSha256 ([string]$CoreEntry.sha256))
}
function Stop-CvrRunnerRuntime {
    $stopStage = 'service-query'
    try {
        Assert-CvrRuntimeMutationAllowed
        $service = Get-CvrRuntimeServiceRecord
        if ($service -and [string]$service.State -notin @('Running','Stopped')) {
            throw 'CVR service state is not stable enough to stop safely.'
        }
        $owner = Get-CvrRuntimeCurrentProcessOwner
        $snapshot = @(Get-CvrRuntimeProcessSnapshot)
        $cvrNames = @('clash-verge.exe','clash-verge-service.exe','verge-mihomo.exe','verge-mihomo-alpha.exe')
        $processes = @($snapshot | Where-Object { [string]$_.Name -in $cvrNames })
        $serviceProcesses = @($processes | Where-Object { [string]$_.Name -ieq 'clash-verge-service.exe' })

        if ($service) {
            if ([string]$service.State -ceq 'Running') {
                if ($serviceProcesses.Count -ne 1 -or [int]$serviceProcesses[0].ProcessId -ne [int]$service.ProcessId) {
                    throw 'Running CVR service process does not match its SCM PID.'
                }
            } elseif ($serviceProcesses.Count -ne 0) {
                throw 'Stopped CVR service still has an executable process.'
            }
        } elseif ($serviceProcesses.Count -ne 0) {
            throw 'An orphan CVR service executable exists without a matching SCM service.'
        }

        $stopStage = 'process-identity-check'
        foreach ($process in $processes) {
            $null = Assert-CvrRuntimeOwnedProcessRow -Process $process -ServiceRecord $service -CurrentOwner $owner
        }

        $stopStage = 'process-tree-capture'
        $rootRows = [Collections.Generic.List[object]]::new()
        foreach ($process in $processes) {
            $parentId = [int]$process.ParentProcessId
            if ($parentId -eq [int]$process.ProcessId) { throw 'CVR process parent identity is circular.' }
            $parentRows = @($processes | Where-Object { [int]$_.ProcessId -eq $parentId })
            if ($parentRows.Count -gt 1) { throw 'CVR process parent identity is ambiguous.' }
            if ($parentRows.Count -eq 1) {
                if (-not $process.CreationUtc -or -not $parentRows[0].CreationUtc) { throw 'CVR process parent creation identity is unavailable.' }
                if ([DateTime]$parentRows[0].CreationUtc -le [DateTime]$process.CreationUtc) { continue }
            }
            $rootRows.Add($process)
        }

        $trees = [Collections.Generic.List[object]]::new()
        $treeIdentityMap = @{}
        foreach ($root in $rootRows) {
            $identities = @(Get-CvrRuntimeProcessTree -Root $root -Snapshot $snapshot -ServiceRecord $service -CurrentOwner $owner)
            foreach ($identity in $identities) {
                $processId = [int]$identity.ProcessId
                if ($treeIdentityMap.ContainsKey($processId)) {
                    if ([DateTime]$treeIdentityMap[$processId] -ne [DateTime]$identity.CreationUtc) {
                        throw 'CVR process appears in multiple trees with conflicting identity.'
                    }
                    throw 'CVR process appears in more than one captured tree.'
                }
                $treeIdentityMap[$processId] = [DateTime]$identity.CreationUtc
            }
            $trees.Add([PSCustomObject]@{ Root=$root; Identities=$identities })
        }

        $serviceTrees = @()
        if ($service -and [int]$service.ProcessId -gt 0) {
            foreach ($tree in $trees) {
                $containsService = @($tree.Identities | Where-Object { [int]$_.ProcessId -eq [int]$service.ProcessId }).Count -gt 0
                if ($containsService) { $serviceTrees += $tree }
            }
            if ($serviceTrees.Count -ne 1) { throw 'Running CVR service is not represented by exactly one verified process tree.' }
        }

        if ($service) {
            if ([string]$service.State -ceq 'Running') {
                $stopStage = 'service-stop-identity-recheck'
                $serviceBeforeStop = Get-CvrRuntimeServiceRecord
                if (-not $serviceBeforeStop -or
                    [string]$serviceBeforeStop.State -cne 'Running' -or
                    [int]$serviceBeforeStop.ProcessId -ne [int]$service.ProcessId -or
                    [string]$serviceBeforeStop.ConfiguredPath -ine [string]$service.ConfiguredPath -or
                    [string]$serviceBeforeStop.Sha256 -cne [string]$service.Sha256 -or
                    [string]$serviceBeforeStop.StartName -cne [string]$service.StartName) {
                    throw 'CVR service identity changed before the stop request.'
                }
                $serviceProcessBeforeStop = @(Get-CvrRuntimeProcessSnapshot | Where-Object {
                    [string]$_.Name -ieq 'clash-verge-service.exe' -and
                    [int]$_.ProcessId -eq [int]$serviceBeforeStop.ProcessId
                })
                if ($serviceProcessBeforeStop.Count -ne 1 -or
                    -not $serviceProcesses[0].CreationUtc -or
                    -not $serviceProcessBeforeStop[0].CreationUtc -or
                    [DateTime]$serviceProcessBeforeStop[0].CreationUtc -ne [DateTime]$serviceProcesses[0].CreationUtc) {
                    throw 'CVR service process identity changed before the stop request.'
                }
                $null = Assert-CvrRuntimeOwnedProcessRow -Process $serviceProcessBeforeStop[0] -ServiceRecord $serviceBeforeStop -CurrentOwner $owner
                $stopStage = 'service-stop-request'
                $null = Invoke-CvrRuntimeJob -Role 'sc-stop'
                $deadline = [DateTime]::UtcNow.AddSeconds(30)
                $stopped = $false
                do {
                    $currentService = Get-CvrRuntimeServiceRecord
                    if (-not $currentService) { throw 'CVR service disappeared before its owned process tree was verified.' }
                    if ([string]$currentService.State -ceq 'Stopped' -and [int]$currentService.ProcessId -eq 0) { $stopped = $true; break }
                    if ([string]$currentService.State -notin @('Running','Stop Pending')) { throw 'CVR service entered an unexpected state while stopping.' }
                    Start-Sleep -Milliseconds 250
                } while ([DateTime]::UtcNow -lt $deadline)
                if (-not $stopped) { throw 'CVR service did not reach stable Stopped state within the bound.' }
            }

            $stopStage = 'service-process-tree-stop'
            foreach ($tree in $serviceTrees) {
                $null = Stop-CvrRuntimeProcessTree -Root $tree.Root -Identities $tree.Identities -ServiceRecord $service -CurrentOwner $owner
            }

            $stopStage = 'service-process-absence-check'
            $serviceAfterStop = Get-CvrRuntimeServiceRecord
            if ($serviceAfterStop -and ([string]$serviceAfterStop.State -cne 'Stopped' -or [int]$serviceAfterStop.ProcessId -ne 0)) {
                throw 'CVR SCM service is not stably stopped before deletion.'
            }
            $afterServiceStop = @(Get-CvrRuntimeProcessSnapshot | Where-Object { [string]$_.Name -ieq 'clash-verge-service.exe' })
            if ($afterServiceStop.Count -ne 0) { throw 'CVR service process remains after its captured tree stop.' }

            if ($serviceAfterStop) {
                $stopStage = 'service-delete-identity-recheck'
                $serviceBeforeDelete = Get-CvrRuntimeServiceRecord
                if (-not $serviceBeforeDelete -or
                    [string]$serviceBeforeDelete.State -cne 'Stopped' -or
                    [int]$serviceBeforeDelete.ProcessId -ne 0 -or
                    [string]$serviceBeforeDelete.ConfiguredPath -ine [string]$serviceAfterStop.ConfiguredPath -or
                    [string]$serviceBeforeDelete.Sha256 -cne [string]$serviceAfterStop.Sha256 -or
                    [string]$serviceBeforeDelete.StartName -cne [string]$serviceAfterStop.StartName) {
                    throw 'CVR service identity changed before the delete request.'
                }
                $serviceProcessesBeforeDelete = @(Get-CvrRuntimeProcessSnapshot | Where-Object {
                    [string]$_.Name -ieq 'clash-verge-service.exe'
                })
                if ($serviceProcessesBeforeDelete.Count -ne 0) {
                    throw 'CVR service executable appeared before the delete request.'
                }
                $stopStage = 'service-delete-request'
                $null = Invoke-CvrRuntimeJob -Role 'sc-delete'
                $deadline = [DateTime]::UtcNow.AddSeconds(30)
                $deleted = $false
                do {
                    $currentService = Get-CvrRuntimeServiceRecord
                    if (-not $currentService) { $deleted = $true; break }
                    if ([string]$currentService.State -cne 'Stopped' -or [int]$currentService.ProcessId -ne 0) {
                        throw 'CVR SCM service changed state during deletion.'
                    }
                    Start-Sleep -Milliseconds 250
                } while ([DateTime]::UtcNow -lt $deadline)
                if (-not $deleted) { throw 'CVR SCM service deletion was not confirmed within the bound.' }
            }
        }

        $stopStage = 'remaining-owned-process-trees'
        $remainingTrees = @($trees | Where-Object {
            $alreadyStopped = $false
            foreach ($serviceTree in $serviceTrees) {
                if ([int]$_.Root.ProcessId -eq [int]$serviceTree.Root.ProcessId) { $alreadyStopped = $true }
            }
            -not $alreadyStopped
        } | Sort-Object -Property @{ Expression = { if ([string]$_.Root.Name -ieq 'clash-verge.exe') { 0 } else { 1 } } })
        foreach ($tree in $remainingTrees) {
            $null = Stop-CvrRuntimeProcessTree -Root $tree.Root -Identities $tree.Identities -ServiceRecord $service -CurrentOwner $owner
        }

        $stopStage = 'final-service-and-process-proof'
        if (Get-CvrRuntimeServiceRecord) { throw 'CVR SCM service still exists after stop and delete.' }
        $finalSnapshot = @(Get-CvrRuntimeProcessSnapshot)
        $remaining = @($finalSnapshot | Where-Object { [string]$_.Name -in $cvrNames })
        if ($remaining.Count -ne 0) { throw 'A CVR-owned process remains after the bounded process-tree stop.' }
        Assert-NoCvrProcesses
        Write-Host 'CVR runner stop result=PASS stage=final-service-and-process-proof'
        return [bool]$true
    } catch {
        Set-CvrRuntimeStopUnconfirmed
        $stopError = $_.Exception.GetBaseException()
        $stopType = $stopError.GetType().Name
        if ($stopType -notmatch '^[A-Za-z][A-Za-z0-9_.]{0,63}$') { $stopType = 'OtherException' }
        Write-Host ("CVR runner stop diagnostic stage={0} type={1} hresult=0x{2}" -f $stopStage, $stopType, ([int]$stopError.HResult).ToString('X8')) -ForegroundColor Red
        if ($stopError.GetType().FullName -ceq 'Stcvrc.CvrNativeProcessException' -and -not [bool]$stopError.TreeStopped) {
            throw $stopError
        }
        throw (New-CvrNativeProcessException -Role 'sc-stop' -Reason 'runner-stop-unconfirmed' -TreeStopped $false -TimedOut $false)
    }
}

# Bounded process containment and exact identity stop proof for staged runtime phases.
function Initialize-CvrRuntimeProcessContainment {
    $nativeWaitsPath = Join-Path $PSScriptRoot 'windows_native_waits.ps1'
    if (-not (Get-Command Initialize-CvrNativeProcessContainment -CommandType Function -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $nativeWaitsPath -PathType Leaf)) {
            throw 'The staged shared native process engine is unavailable.'
        }
        $nativeWaitsItem = Get-Item -LiteralPath $nativeWaitsPath -Force -ErrorAction Stop
        if (([int]$nativeWaitsItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'The staged shared native process engine is not a regular file.'
        }
        . $nativeWaitsPath
    }
    Initialize-CvrNativeProcessContainment
}

function Set-CvrRuntimeStopUnconfirmed {
    $script:cvrRuntimeMutationBlocked = $true
}

function Assert-CvrRuntimeMutationAllowed {
    if ($script:cvrRuntimeMutationBlocked) {
        throw 'CVR runtime mutation is blocked because process stop was not proven.'
    }
}

function Get-CvrRuntimeExpectedPin {
    param([Parameter(Mandatory)][ValidateSet('gui258','serviceExe258','programFilesCore','serviceCore','candidateCore','updateInstaller','updateHelper','recoveryInstaller','recoveryHelper')][string]$Name)
    if ($script:idleTargetRuntime) {
        $value = [string]$script:idleTargetRuntime.Context.ExpectedPins[$Name]
    } else {
        switch -Exact ($Name) {
            'gui258' { $value = [string]$env:CVR_258_GUI_SHA256 }
            'serviceExe258' { $value = [string]$env:CVR_258_SERVICE_SHA256 }
            'programFilesCore' { $value = [string]$script:stockProgramFilesCore.sha256 }
            'serviceCore' { $value = [string]$script:coreSha }
            'candidateCore' { $value = [string]$script:coreSha }
            'updateInstaller' {
                $releases = @($script:manifest.releases | Where-Object { [string]$_.version -ceq '2.5.10' })
                if ($releases.Count -ne 1) { throw 'Pinned CVR update release is ambiguous.' }
                $value = [string]$releases[0].assets.installer.sha256
            }
            'updateHelper' {
                $releases = @($script:manifest.releases | Where-Object { [string]$_.version -ceq '2.5.10' })
                if ($releases.Count -ne 1) { throw 'Pinned CVR update release is ambiguous.' }
                $value = [string]$releases[0].serviceInstallHelperSha256
            }
            'recoveryInstaller' {
                $releases = @($script:manifest.releases | Where-Object { [string]$_.version -ceq '2.5.8' })
                if ($releases.Count -ne 1) { throw 'Pinned CVR recovery release is ambiguous.' }
                $value = [string]$releases[0].assets.installer.sha256
            }
            'recoveryHelper' {
                $releases = @($script:manifest.releases | Where-Object { [string]$_.version -ceq '2.5.8' })
                if ($releases.Count -ne 1) { throw 'Pinned CVR recovery release is ambiguous.' }
                $value = [string]$releases[0].serviceInstallHelperSha256
            }
        }
    }
    if ($value -notmatch '^[0-9a-fA-F]{64}$') { throw 'Pinned runtime input identity is unavailable.' }
    return $value.ToLowerInvariant()
}

function Assert-CvrRuntimeFilePin {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$ExpectedSha256)
    $fullPath = [IO.Path]::GetFullPath($Path)
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    if ($item.PSIsContainer -or
        (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
        $ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
        (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $ExpectedSha256.ToLowerInvariant()) {
        throw 'Pinned runtime executable failed its path or SHA256 check.'
    }
    return $fullPath
}

function Get-CvrSystemToolPath {
    param([Parameter(Mandatory)][ValidateSet('sc.exe')][string]$Name)
    $systemDirectory = [IO.Path]::GetFullPath([Environment]::SystemDirectory).TrimEnd([char]92)
    $path = [IO.Path]::GetFullPath((Join-Path $systemDirectory $Name))
    if ([IO.Path]::GetDirectoryName($path) -ine $systemDirectory) { throw 'Windows system command path is invalid.' }
    $null = Assert-CvrRuntimeFilePin -Path $path -ExpectedSha256 ((Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash)
    return $path
}

function Get-CvrRuntimeAllowedProcessHashes {
    param([ValidateSet('gui','service','core')][string]$Role)
    $values = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($script:idleTargetRuntime) {
        $pins = $script:idleTargetRuntime.Context.ExpectedPins
        if ($Role -ceq 'gui') {
            foreach ($value in @([string]$pins.gui258,[string]$script:idleTargetRuntime.CandidateGuiSha256)) {
                if ($value -match '^[0-9a-fA-F]{64}$') { $null = $values.Add($value.ToLowerInvariant()) }
            }
        } elseif ($Role -ceq 'service') {
            foreach ($value in @([string]$pins.serviceExe258,[string]$script:idleTargetRuntime.CandidateServiceExeSha256)) {
                if ($value -match '^[0-9a-fA-F]{64}$') { $null = $values.Add($value.ToLowerInvariant()) }
            }
        } else {
            foreach ($name in @('programFilesCore','serviceCore','candidateCore')) {
                $value = [string]$pins[$name]
                if ($value -match '^[0-9a-fA-F]{64}$') { $null = $values.Add($value.ToLowerInvariant()) }
            }
        }
    } else {
        if ($Role -ceq 'gui') {
            foreach ($value in @([string]$env:CVR_258_GUI_SHA256,[string]$env:CVR_2510_GUI_SHA256)) {
                if ($value -match '^[0-9a-fA-F]{64}$') { $null = $values.Add($value.ToLowerInvariant()) }
            }
        } elseif ($Role -ceq 'service') {
            foreach ($value in @([string]$env:CVR_258_SERVICE_SHA256,[string]$env:CVR_2510_SERVICE_SHA256)) {
                if ($value -match '^[0-9a-fA-F]{64}$') { $null = $values.Add($value.ToLowerInvariant()) }
            }
        } else {
            foreach ($value in @([string]$script:coreSha,[string]$script:stockProgramFilesCore.sha256)) {
                if ($value -match '^[0-9a-fA-F]{64}$') { $null = $values.Add($value.ToLowerInvariant()) }
            }
        }
    }
    if ($values.Count -eq 0) { throw 'No verified process hash is available for this CVR role.' }
    return ,$values
}

function Start-CvrRuntimeJob {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('installer-2.5.8','installer-2.5.10','helper-2.5.8-core','helper-2.5.8-service','helper-2.5.10-core','helper-2.5.10-service','overlay-gui-2.5.10','sc-stop','sc-delete')][string]$Role,
        [string[]]$InstallerArguments = @(),
        [string]$CorePath,
        [string]$CoreSha256
    )
    Assert-CvrRuntimeMutationAllowed
    Initialize-CvrRuntimeProcessContainment
    $path = $null
    $arguments = [Collections.Generic.List[string]]::new()
    $timeoutSeconds = 0
    switch -Exact ($Role) {
        'installer-2.5.8' {
            if (($InstallerArguments -join '|') -cnotin @('/S|/P|/NS','/S|/P|/UPDATE|/NS')) { throw 'CVR installer arguments are outside the fixed allowlist.' }
            $version = '2.5.8'; $pinName = 'recoveryInstaller'; $timeoutSeconds = 120
            $path = [string]$script:installerPaths[$version]
            if ($script:idleTargetRuntime -and [IO.Path]::GetFullPath($path) -ine [IO.Path]::GetFullPath([string]$script:idleTargetRuntime.Context.Capture.pinnedFiles.recoveryInstaller)) { throw 'Pinned recovery installer path changed.' }
            $arguments.AddRange([string[]]$InstallerArguments)
        }
        'installer-2.5.10' {
            if (($InstallerArguments -join '|') -cnotin @('/S|/P|/NS','/S|/P|/UPDATE|/NS')) { throw 'CVR installer arguments are outside the fixed allowlist.' }
            $version = '2.5.10'; $pinName = 'updateInstaller'; $timeoutSeconds = 120
            $path = [string]$script:installerPaths[$version]
            if ($script:idleTargetRuntime -and [IO.Path]::GetFullPath($path) -ine [IO.Path]::GetFullPath([string]$script:idleTargetRuntime.Context.Capture.pinnedFiles.updateInstaller)) { throw 'Pinned update installer path changed.' }
            $arguments.AddRange([string[]]$InstallerArguments)
        }
        'helper-2.5.8-core' { $version='2.5.8'; $pinName='recoveryHelper'; $timeoutSeconds=60 }
        'helper-2.5.8-service' { $version='2.5.8'; $pinName='recoveryHelper'; $timeoutSeconds=60 }
        'helper-2.5.10-core' { $version='2.5.10'; $pinName='updateHelper'; $timeoutSeconds=60 }
        'helper-2.5.10-service' { $version='2.5.10'; $pinName='updateHelper'; $timeoutSeconds=60 }
        'overlay-gui-2.5.10' {
            $timeoutSeconds = 5
            $path = [IO.Path]::GetFullPath((Join-Path $script:installDirectory 'clash-verge.exe'))
            $expectedGui = if ($script:idleTargetRuntime) { [string]$script:idleTargetRuntime.CandidateGuiSha256 } else { [string]$env:CVR_2510_GUI_SHA256 }
            $null = Assert-CvrRuntimeFilePin -Path $path -ExpectedSha256 $expectedGui
        }
        'sc-stop' {
            $timeoutSeconds = 30
            $path = Get-CvrSystemToolPath -Name 'sc.exe'
            $arguments.Add('stop'); $arguments.Add('clash_verge_service')
        }
        'sc-delete' {
            $timeoutSeconds = 30
            $path = Get-CvrSystemToolPath -Name 'sc.exe'
            $arguments.Add('delete'); $arguments.Add('clash_verge_service')
        }
    }
    if ($Role -like 'installer-*') {
        $expectedSha = Get-CvrRuntimeExpectedPin -Name $pinName
    } elseif ($Role -like 'helper-*') {
        if ($CorePath -notmatch '(?i)verge-mihomo\.exe$' -or $CoreSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'Pinned service helper input is malformed.' }
        $helperRecord = Get-CvrServiceInstallHelper -Version $version
        $path = [string]$helperRecord.path
        if ([string]$helperRecord.sha256 -cne (Get-CvrRuntimeExpectedPin -Name $pinName)) { throw 'Pinned service helper SHA256 differs from the verified candidate.' }
        $coreFullPath = [IO.Path]::GetFullPath($CorePath)
        $inputAllowed = $false
        if ($script:idleTargetRuntime) {
            $capture = $script:idleTargetRuntime.Context.Capture
            if ($coreFullPath -ieq [IO.Path]::GetFullPath([string]$capture.pinnedFiles.candidateCore) -and
                $CoreSha256 -ieq [string]$script:idleTargetRuntime.Context.ExpectedPins.candidateCore) { $inputAllowed = $true }
            foreach ($entry in @($capture.corePair.programFiles,$capture.corePair.service)) {
                if ($coreFullPath -ieq [IO.Path]::GetFullPath([string]$entry.backup) -and
                    $CoreSha256 -ieq [string]$entry.sha256) { $inputAllowed = $true }
            }
        }
        foreach ($entry in @($script:approvedCoreHelperInputs)) {
            if ($entry -and $coreFullPath -ieq [IO.Path]::GetFullPath([string]$entry.path) -and
                $CoreSha256 -ieq [string]$entry.sha256) { $inputAllowed = $true }
        }
        if (-not $script:idleTargetRuntime -and $env:CUSTOM_CORE -and
            $coreFullPath -ieq [IO.Path]::GetFullPath([string]$env:CUSTOM_CORE) -and
            $CoreSha256 -ieq [string]$script:coreSha) { $inputAllowed = $true }
        if (-not $inputAllowed) { throw 'Pinned service helper source is outside the candidate or protected preimage allowlist.' }
        $null = Assert-CvrRuntimeFilePin -Path $coreFullPath -ExpectedSha256 $CoreSha256
        if ($Role -like '*-service') { $arguments.Add('--install-service') }
        $arguments.Add('--install-core'); $arguments.Add($coreFullPath); $arguments.Add('--sha256'); $arguments.Add($CoreSha256.ToLowerInvariant())
        $expectedSha = Get-CvrRuntimeExpectedPin -Name $pinName
    } elseif ($Role -ceq 'overlay-gui-2.5.10') {
        $expectedSha = if ($script:idleTargetRuntime) { [string]$script:idleTargetRuntime.CandidateGuiSha256 } else { [string]$env:CVR_2510_GUI_SHA256 }
    } else {
        $expectedSha = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    if (-not $path) { throw 'Pinned runtime executable path is unavailable.' }
    $path = Assert-CvrRuntimeFilePin -Path $path -ExpectedSha256 ([string]$expectedSha)
    $nativeRole = $Role
    if ($Role -like 'helper-2.5.8-*') { $nativeRole = 'helper-2.5.8' }
    elseif ($Role -like 'helper-2.5.10-*') { $nativeRole = 'helper-2.5.10' }
    elseif ($Role -ceq 'overlay-gui-2.5.10') { $nativeRole = 'gui-2.5.10' }
    $deadlineWatch = [Diagnostics.Stopwatch]::StartNew()
    $deadlineMilliseconds = if ($Role -ceq 'overlay-gui-2.5.10') { 150000 } else { $timeoutSeconds * 1000 }
    Write-Host ("CVR runtime job start role={0} timeoutSeconds={1}" -f $Role,$timeoutSeconds)
    try {
        $process = Start-CvrNativeJobProcess -Role $nativeRole -FilePath $path -ExpectedSha256 ([string]$expectedSha) -ArgumentList ([string[]]$arguments.ToArray()) -WorkingDirectory ([IO.Path]::GetDirectoryName($path)) -DeadlineWatch $deadlineWatch -DeadlineMilliseconds $deadlineMilliseconds -CleanupTimeoutMilliseconds 10000 -VisibleWindow:($Role -ceq 'overlay-gui-2.5.10')
        $process | Add-Member -MemberType NoteProperty -Name RuntimeRole -Value $Role -Force
        $process | Add-Member -MemberType NoteProperty -Name TimeoutSeconds -Value $timeoutSeconds -Force
        return $process
    } catch {
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) { Set-CvrRuntimeStopUnconfirmed }
        throw
    }
}

function Complete-CvrRuntimeJob {
    param([Parameter(Mandatory)]$Process)
    $role = if ($Process.RuntimeRole) { [string]$Process.RuntimeRole } else { [string]$Process.Role }
    try {
        return Complete-CvrNativeJobProcess -NativeProcess $Process -OperationTimeoutMilliseconds ([int]$Process.TimeoutSeconds * 1000)
    } catch {
        $failure = $_.Exception
        if ($failure -is [Stcvrc.CvrNativeProcessException]) {
            if (-not [bool]$failure.TreeStopped) { Set-CvrRuntimeStopUnconfirmed }
            throw $failure
        }
        Set-CvrRuntimeStopUnconfirmed
        throw (New-CvrNativeProcessException -Role $role -Reason 'job-query' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds ([long]$Process.DeadlineWatch.ElapsedMilliseconds))
    }
}

function Close-CvrRuntimeJob {
    param([AllowNull()]$Process)
    if (-not $Process -or $Process.Closed) { return }
    if (-not $Process.Completed) {
        try {
            $cleanup = Stop-CvrNativeProcessTree -NativeProcess $Process -GraceWaitMilliseconds 1000
        } catch {
            Set-CvrRuntimeStopUnconfirmed
            if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) { throw $_.Exception }
            throw (New-CvrNativeProcessException -Role ([string]$Process.Role) -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds ([long]$Process.DeadlineWatch.ElapsedMilliseconds))
        }
        if (-not [bool]$cleanup.confirmed) {
            Set-CvrRuntimeStopUnconfirmed
            if ($cleanup.exception -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$cleanup.exception.TreeStopped) { throw $cleanup.exception }
            throw (New-CvrNativeProcessException -Role ([string]$Process.Role) -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut ([bool]$cleanup.result.TimedOut) -ElapsedMilliseconds ([long]$Process.DeadlineWatch.ElapsedMilliseconds))
        }
        return
    }
    Close-CvrNativeJobProcess -NativeProcess $Process
}

function Resolve-CvrRuntimeJobFailure {
    param(
        [AllowNull()][System.Exception]$ActionFailure,
        [AllowEmptyCollection()][Collections.Generic.List[System.Exception]]$CleanupFailures
    )
    if ($ActionFailure -and (Test-CvrNativeJobStopUnconfirmed -ErrorValue $ActionFailure)) { throw $ActionFailure }
    foreach ($cleanupFailure in $CleanupFailures) {
        if ($cleanupFailure -and (Test-CvrNativeJobStopUnconfirmed -ErrorValue $cleanupFailure)) { throw $cleanupFailure }
    }
    if ($ActionFailure) { throw $ActionFailure }
    foreach ($cleanupFailure in $CleanupFailures) {
        if ($cleanupFailure) { throw $cleanupFailure }
    }
}

function Invoke-CvrRuntimeJob {
    param(
        [Parameter(Mandatory)][ValidateSet('installer-2.5.8','installer-2.5.10','helper-2.5.8-core','helper-2.5.8-service','helper-2.5.10-core','helper-2.5.10-service','sc-stop','sc-delete')][string]$Role,
        [string[]]$InstallerArguments = @(),
        [string]$CorePath,
        [string]$CoreSha256
    )
    $process = $null
    $result = $null
    $actionFailure = $null
    $cleanupFailures = [Collections.Generic.List[System.Exception]]::new()
    try {
        $process = Start-CvrRuntimeJob -Role $Role -InstallerArguments $InstallerArguments -CorePath $CorePath -CoreSha256 $CoreSha256
        $result = Complete-CvrRuntimeJob -Process $process
    } catch {
        $actionFailure = $_.Exception
    }
    if ($process) {
        try { Close-CvrRuntimeJob -Process $process }
        catch { $cleanupFailures.Add($_.Exception) }
    }
    Resolve-CvrRuntimeJobFailure -ActionFailure $actionFailure -CleanupFailures $cleanupFailures
    return $result
}

function Get-CvrRuntimeProcessSnapshot {
    $rows = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    $records = [Collections.Generic.List[object]]::new()
    foreach ($row in $rows) {
        $processId = [int]$row.ProcessId
        if ($processId -le 0) { continue }
        $created = $null
        try {
            if ($row.CreationDate -is [DateTime]) { $created = $row.CreationDate.ToUniversalTime() }
            elseif ([string]$row.CreationDate) { $created = [Management.ManagementDateTimeConverter]::ToDateTime([string]$row.CreationDate).ToUniversalTime() }
        } catch { $created = $null }
        $records.Add([PSCustomObject]@{
            ProcessId=$processId
            ParentProcessId=[int]$row.ParentProcessId
            Name=[string]$row.Name
            ExecutablePath=[string]$row.ExecutablePath
            CreationUtc=$created
            Raw=$row
        })
    }
    return $records.ToArray()
}

function Get-CvrRuntimeProcessOwnerSid {
    param([Parameter(Mandatory)]$Process)
    $result = Invoke-CimMethod -InputObject $Process.Raw -MethodName GetOwnerSid -ErrorAction Stop
    if ([int]$result.ReturnValue -ne 0 -or [string]$result.Sid -notmatch '^S-\d-\d+(?:-\d+)+$') {
        throw 'CVR process owner could not be verified.'
    }
    return [string]$result.Sid
}

function Get-CvrRuntimeCurrentProcessOwner {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $current = [Diagnostics.Process]::GetCurrentProcess()
    try {
        if (-not $identity.User -or $current.SessionId -lt 0) { throw 'Current process owner or session is unavailable.' }
        return [PSCustomObject]@{ Sid=[string]$identity.User.Value; SessionId=[int]$current.SessionId }
    } finally {
        $identity.Dispose()
        $current.Dispose()
    }
}

function Get-CvrRuntimeServiceRecord {
    $records = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='clash_verge_service'" -ErrorAction Stop)
    if ($records.Count -gt 1) { throw 'CVR service identity is ambiguous.' }
    if ($records.Count -eq 0) { return $null }
    $record = $records[0]
    $expectedPath = [IO.Path]::GetFullPath((Join-Path $script:serviceData 'bin\clash-verge-service.exe'))
    $rawPath = [string]$record.PathName
    if ($rawPath -match '^\s*"([^"]+)"\s*$') { $configuredPath = [string]$Matches[1] }
    elseif ($rawPath -match '^\s*[^"\s]+\s*$') { $configuredPath = $rawPath.Trim() }
    else { throw 'CVR service command line is not a single pinned executable path.' }
    if ([IO.Path]::GetFullPath($configuredPath) -ine $expectedPath) { throw 'CVR service configured image path is not the pinned service executable.' }
    if ([string]$record.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')) {
        throw 'CVR service account is not LocalSystem.'
    }
    $serviceSha = (Get-FileHash -LiteralPath $expectedPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if (-not (Get-CvrRuntimeAllowedProcessHashes -Role service).Contains($serviceSha)) {
        throw 'CVR service executable SHA256 is outside the pinned allowlist.'
    }
    $processId = [int]$record.ProcessId
    $state = [string]$record.State
    if ($state -notin @('Stopped','Running','Start Pending','Stop Pending','Continue Pending','Pause Pending','Paused')) {
        throw 'CVR service state is not recognized.'
    }
    if (($state -ceq 'Stopped' -and $processId -ne 0) -or
        ($state -ceq 'Running' -and $processId -le 0) -or
        ($state -in @('Start Pending','Stop Pending','Continue Pending','Pause Pending') -and $processId -le 0)) {
        throw 'CVR service PID does not match its SCM state.'
    }
    return [PSCustomObject]@{
        ProcessId=$processId
        State=$state
        StartName=[string]$record.StartName
        ConfiguredPath=$expectedPath
        Sha256=$serviceSha
        Raw=$record
    }
}

function Assert-CvrRuntimeOwnedProcessRow {
    param(
        [Parameter(Mandatory)]$Process,
        [AllowNull()]$ServiceRecord,
        [Parameter(Mandatory)]$CurrentOwner
    )
    if (-not $Process.ExecutablePath -or -not $Process.CreationUtc -or
        [string]::IsNullOrWhiteSpace([string]$Process.Name)) {
        throw 'CVR process path or creation identity is unavailable.'
    }
    $path = [IO.Path]::GetFullPath([string]$Process.ExecutablePath)
    $name = [string]$Process.Name
    $role = $null
    $expectedPath = $null
    $expectedOwnerSid = $null
    $expectedSessionId = 0
    if ($name -ieq 'clash-verge.exe') {
        $role = 'gui'
        $expectedPath = [IO.Path]::GetFullPath((Join-Path $script:installDirectory 'clash-verge.exe'))
        $expectedOwnerSid = [string]$CurrentOwner.Sid
        $expectedSessionId = [int]$CurrentOwner.SessionId
    } elseif ($name -ieq 'clash-verge-service.exe') {
        $role = 'service'
        if (-not $ServiceRecord -or [int]$ServiceRecord.ProcessId -le 0 -or
            [int]$Process.ProcessId -ne [int]$ServiceRecord.ProcessId) {
            throw 'CVR service process is not bound to its SCM identity.'
        }
        $expectedPath = [IO.Path]::GetFullPath((Join-Path $script:serviceData 'bin\clash-verge-service.exe'))
        $expectedOwnerSid = 'S-1-5-18'
        $expectedSessionId = 0
    } elseif ($name -ieq 'verge-mihomo.exe' -or $name -ieq 'verge-mihomo-alpha.exe') {
        $role = 'core'
        $appCoreDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath((Join-Path $script:installDirectory 'verge-mihomo.exe')))
        $serviceCoreDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath((Join-Path $script:serviceData 'cores\verge-mihomo.exe')))
        $actualDirectory = [IO.Path]::GetDirectoryName($path)
        if ($actualDirectory -ieq $appCoreDirectory) {
            $expectedPath = Join-Path $appCoreDirectory $name
            $expectedOwnerSid = [string]$CurrentOwner.Sid
            $expectedSessionId = [int]$CurrentOwner.SessionId
        } elseif ($actualDirectory -ieq $serviceCoreDirectory) {
            $expectedPath = Join-Path $serviceCoreDirectory $name
            $expectedOwnerSid = 'S-1-5-18'
            $expectedSessionId = 0
        } else {
            throw 'CVR core process executable path is outside the installed core directories.'
        }
    } else {
        throw 'A CVR-owned process tree contains an identity outside the stop allowlist.'
    }
    if ($path -ine [IO.Path]::GetFullPath($expectedPath)) { throw 'CVR process image path does not match its owned role.' }
    $actualSha = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if (-not (Get-CvrRuntimeAllowedProcessHashes -Role $role).Contains($actualSha)) {
        throw 'CVR process image SHA256 is outside the role pin allowlist.'
    }
    $ownerSid = Get-CvrRuntimeProcessOwnerSid -Process $Process
    if ($ownerSid -cne $expectedOwnerSid -or [int]$Process.Raw.SessionId -ne $expectedSessionId) {
        throw 'CVR process owner or session does not match its owned role.'
    }
    return [bool]$true
}

function Get-CvrRuntimeProcessTree {
    param(
        [Parameter(Mandatory)]$Root,
        [Parameter(Mandatory)][object[]]$Snapshot,
        [AllowNull()]$ServiceRecord,
        [Parameter(Mandatory)]$CurrentOwner
    )
    if (-not $Root.CreationUtc) { throw 'CVR process creation identity is unavailable.' }
    $rootRows = @($Snapshot | Where-Object {
        [int]$_.ProcessId -eq [int]$Root.ProcessId -and
        $_.CreationUtc -and [DateTime]$_.CreationUtc -eq [DateTime]$Root.CreationUtc
    })
    if ($rootRows.Count -ne 1) { throw 'CVR process root identity changed during tree capture.' }
    $identities = [Collections.Generic.List[object]]::new()
    $known = @{}
    $depthByPid = @{}
    $known[[int]$Root.ProcessId] = [DateTime]$Root.CreationUtc
    $depthByPid[[int]$Root.ProcessId] = 0
    $rootIdentity = [PSCustomObject]@{
        ProcessId=[int]$Root.ProcessId; ParentProcessId=[int]$Root.ParentProcessId
        CreationUtc=[DateTime]$Root.CreationUtc; Name=[string]$Root.Name
        ExecutablePath=[string]$Root.ExecutablePath; Depth=0
    }
    $null = Assert-CvrRuntimeOwnedProcessRow -Process $Root -ServiceRecord $ServiceRecord -CurrentOwner $CurrentOwner
    $identities.Add($rootIdentity)
    $added = $true
    while ($added) {
        $added = $false
        foreach ($row in $Snapshot) {
            $rowProcessId = [int]$row.ProcessId
            if ($known.ContainsKey($rowProcessId)) {
                if (-not $row.CreationUtc -or [DateTime]$known[$rowProcessId] -ne [DateTime]$row.CreationUtc) {
                    throw 'CVR process identity changed during tree capture.'
                }
                continue
            }
            $parentId = [int]$row.ParentProcessId
            if (-not $known.ContainsKey($parentId)) { continue }
            if (-not $row.CreationUtc) { throw 'CVR descendant creation identity is unavailable.' }
            $parentRows = @($Snapshot | Where-Object { [int]$_.ProcessId -eq $parentId })
            if ($parentRows.Count -ne 1 -or -not $parentRows[0].CreationUtc -or
                [DateTime]$parentRows[0].CreationUtc -ne [DateTime]$known[$parentId]) {
                throw 'CVR descendant parent identity is unavailable or reused.'
            }
            if ([DateTime]$row.CreationUtc -lt [DateTime]$known[$parentId]) {
                throw 'CVR descendant creation order is ambiguous.'
            }
            $known[$rowProcessId] = [DateTime]$row.CreationUtc
            $depthByPid[$rowProcessId] = [int]$depthByPid[$parentId] + 1
            $null = Assert-CvrRuntimeOwnedProcessRow -Process $row -ServiceRecord $ServiceRecord -CurrentOwner $CurrentOwner
            $identities.Add([PSCustomObject]@{
                ProcessId=$rowProcessId; ParentProcessId=$parentId; CreationUtc=[DateTime]$row.CreationUtc
                Name=[string]$row.Name; ExecutablePath=[string]$row.ExecutablePath; Depth=[int]$depthByPid[$rowProcessId]
            })
            $added = $true
        }
    }
    return $identities.ToArray()
}

function Stop-CvrRuntimeProcessTree {
    param(
        [Parameter(Mandatory)]$Root,
        [Parameter(Mandatory)][object[]]$Identities,
        [AllowNull()]$ServiceRecord,
        [Parameter(Mandatory)]$CurrentOwner
    )
    Assert-CvrRuntimeMutationAllowed
    $known = @{}
    $depthByPid = @{}
    $tracked = [Collections.Generic.List[object]]::new()
    foreach ($identity in $Identities) {
        if (-not $identity.CreationUtc -or [int]$identity.ProcessId -le 0 -or -not $identity.ExecutablePath) {
            throw 'CVR process tree input is incomplete.'
        }
        if ($known.ContainsKey([int]$identity.ProcessId) -and
            [DateTime]$known[[int]$identity.ProcessId] -ne [DateTime]$identity.CreationUtc) {
            throw 'CVR process tree input contains a reused process identity.'
        }
        $known[[int]$identity.ProcessId] = [DateTime]$identity.CreationUtc
        $depthByPid[[int]$identity.ProcessId] = [int]$identity.Depth
        $tracked.Add($identity)
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $snapshot = @(Get-CvrRuntimeProcessSnapshot)
        foreach ($row in $snapshot) {
            if ($known.ContainsKey([int]$row.ProcessId) -and
                (-not $row.CreationUtc -or [DateTime]$row.CreationUtc -ne [DateTime]$known[[int]$row.ProcessId])) {
                throw 'CVR process identity was reused during tree stop.'
            }
            $childId = [int]$row.ProcessId
            if ($known.ContainsKey($childId)) { continue }
            $parentId = [int]$row.ParentProcessId
            if (-not $known.ContainsKey($parentId)) { continue }
            if (-not $row.CreationUtc) { throw 'CVR descendant stop identity is unavailable.' }
            $parentRows = @($snapshot | Where-Object { [int]$_.ProcessId -eq $parentId })
            if ($parentRows.Count -ne 1 -or -not $parentRows[0].CreationUtc -or
                [DateTime]$parentRows[0].CreationUtc -ne [DateTime]$known[$parentId]) {
                throw 'CVR descendant appeared after its parent identity became unavailable.'
            }
            if ([DateTime]$row.CreationUtc -lt [DateTime]$known[$parentId]) {
                throw 'CVR descendant creation order is ambiguous during stop.'
            }
            $null = Assert-CvrRuntimeOwnedProcessRow -Process $row -ServiceRecord $ServiceRecord -CurrentOwner $CurrentOwner
            $known[$childId] = [DateTime]$row.CreationUtc
            $depthByPid[$childId] = [int]$depthByPid[$parentId] + 1
            $identity = [PSCustomObject]@{
                ProcessId=$childId; ParentProcessId=$parentId; CreationUtc=[DateTime]$row.CreationUtc
                Name=[string]$row.Name; ExecutablePath=[string]$row.ExecutablePath; Depth=[int]$depthByPid[$childId]
            }
            $tracked.Add($identity)
        }

        $active = [Collections.Generic.List[object]]::new()
        foreach ($identity in $tracked) {
            $matches = @($snapshot | Where-Object { [int]$_.ProcessId -eq [int]$identity.ProcessId })
            if ($matches.Count -gt 1) { throw 'CVR process ID is ambiguous during stop.' }
            if ($matches.Count -eq 1) {
                if (-not $matches[0].CreationUtc -or [DateTime]$matches[0].CreationUtc -ne [DateTime]$identity.CreationUtc) {
                    throw 'CVR process identity changed during stop.'
                }
                $null = Assert-CvrRuntimeOwnedProcessRow -Process $matches[0] -ServiceRecord $ServiceRecord -CurrentOwner $CurrentOwner
                $active.Add($identity)
            }
        }
        if ($active.Count -eq 0) { return [bool]$true }

        $ordered = @($active | Sort-Object -Property Depth -Descending)
        foreach ($identity in $ordered) {
            $stillCurrent = @($snapshot | Where-Object {
                [int]$_.ProcessId -eq [int]$identity.ProcessId -and
                $_.CreationUtc -and [DateTime]$_.CreationUtc -eq [DateTime]$identity.CreationUtc
            })
            if ($stillCurrent.Count -ne 1) { continue }
            $request = [Stcvrc.CvrJobProcess]::RequestTerminateExisting(
                [int]$identity.ProcessId,
                ([DateTime]$identity.CreationUtc).ToFileTimeUtc(),
                [string]$identity.ExecutablePath
            )
            if ([string]$request.Outcome -in @('identity-mismatch','unavailable')) {
                throw 'CVR process termination could not be requested for the verified identity.'
            }
        }
        Start-Sleep -Milliseconds 75
    } while ([DateTime]::UtcNow -lt $deadline)
    Set-CvrRuntimeStopUnconfirmed
    throw 'CVR process tree remained present after the bounded stop.'
}

function Get-CvrIdleHostExercisePort([Collections.Generic.HashSet[int]]$UsedPorts,[ValidateSet('tcp','udp')][string]$Transport) {
    if ($Transport -ceq 'tcp') {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        try { $listener.Start(); $port = [int]$listener.LocalEndpoint.Port } finally { $listener.Stop() }
    } else {
        $socket = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        try { $port = [int]$socket.Client.LocalEndPoint.Port } finally { $socket.Dispose() }
    }
    if ($port -lt 1 -or -not $UsedPorts.Add($port)) { throw 'Host exercise could not reserve a distinct loopback port.' }
    return $port
}

function New-CvrIdleHostProtectedFile([string]$Path, [byte[]]$Bytes) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $stream.Dispose()
    $null = Set-CvrIdleCaptureAcl -Path $Path
    [IO.File]::WriteAllBytes($Path, $Bytes)
    $null = Assert-CvrIdleCaptureAcl -Path $Path
}

function Get-CvrIdleHostExerciseConhostIdentity {
    param(
        [Parameter(Mandatory)][object]$NativeProcess,
        [Parameter(Mandatory)][object]$Snapshot,
        [Parameter(Mandatory)][string]$ExpectedOwnerSid
    )
    $invalid = 'Host exercise system console identity is invalid.'
    $root = [uint32]$Snapshot.RootProcessId
    $ids = @($Snapshot.ProcessIds | ForEach-Object { [uint32]$_ })
    if ([string]$NativeProcess.Role -cne 'fixture-server' -or -not $Snapshot.Complete -or -not $Snapshot.Stable -or
        $Snapshot.RootExited -or $root -eq 0 -or $root -ne [uint32]$NativeProcess.Job.RootProcessId -or
        $ids.Count -ne 2 -or @($ids | Where-Object { $_ -eq $root }).Count -ne 1) { throw $invalid }
    $child = [uint32](@($ids | Where-Object { $_ -ne $root })[0])
    if ($child -eq 0) { throw $invalid }
    $rows = @(Get-CvrRuntimeProcessSnapshot | Where-Object { [uint32]$_.ProcessId -eq $child })
    $path = [IO.Path]::GetFullPath((Join-Path ([Environment]::SystemDirectory) 'conhost.exe'))
    $started = $NativeProcess.Job.StartedUtc
    if ($rows.Count -ne 1 -or [string]$rows[0].Name -ine 'conhost.exe' -or
        [uint32]$rows[0].ParentProcessId -ne $root -or $rows[0].CreationUtc -isnot [DateTime] -or
        $started -isnot [DateTime] -or $rows[0].CreationUtc -lt $started.AddTicks(-10) -or
        $rows[0].CreationUtc -gt [DateTime]::UtcNow.AddSeconds(1) -or
        [string]::IsNullOrEmpty([string]$rows[0].ExecutablePath) -or
        [IO.Path]::GetFullPath([string]$rows[0].ExecutablePath) -ine $path) { throw $invalid }
    Assert-CvrRuntimeProbeNoReparsePath -Path $path
    $owner = Get-CvrRuntimeProcessOwnerSid -Process $rows[0]
    if ($owner -cne $ExpectedOwnerSid) { throw $invalid }
    $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    $acl = Get-CvrRuntimeProbeAclSha -Path $path
    $after = Get-CvrNativeJobProcessIdSnapshot -NativeProcess $NativeProcess
    $afterIds = @($after.ProcessIds | ForEach-Object { [uint32]$_ })
    if (-not $after.Complete -or -not $after.Stable -or $after.RootExited -or
        [uint32]$after.RootProcessId -ne $root -or $afterIds.Count -ne 2 -or
        $afterIds -notcontains $root -or $afterIds -notcontains $child) { throw $invalid }
    return [PSCustomObject]@{ ProcessId=$child; CreationUtc=$rows[0].CreationUtc; Sha256=$sha; AclSha256=$acl; OwnerSid=$owner }
}

function Get-CvrIdleHostExerciseProcessIdentity {
    param(
        [Parameter(Mandatory)][object]$NativeProcess,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Sha256,
        [Parameter(Mandatory)][DateTime]$LaunchStartedUtc,
        [Parameter(Mandatory)][string]$ExpectedOwnerSid
    )
    $identityWatch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $jobSnapshot = Get-CvrNativeJobProcessIdSnapshot -NativeProcess $NativeProcess
        $remainingMs = 1500 - $identityWatch.ElapsedMilliseconds
        $jobIdentityValid = $remainingMs -gt 0 -and $jobSnapshot.Complete -and $jobSnapshot.Stable -and -not $jobSnapshot.RootExited -and
            [uint64]$jobSnapshot.RootProcessId -ne 0 -and @($jobSnapshot.ProcessIds).Count -eq 1 -and
            [uint64]$jobSnapshot.ProcessIds[0] -eq [uint64]$jobSnapshot.RootProcessId
        $conhostCandidate = [string]$NativeProcess.Role -ceq 'fixture-server' -and
            $remainingMs -gt 0 -and $jobSnapshot.Complete -and $jobSnapshot.Stable -and -not $jobSnapshot.RootExited -and
            [uint64]$jobSnapshot.RootProcessId -ne 0 -and @($jobSnapshot.ProcessIds).Count -eq 2
        if ($jobIdentityValid -or $conhostCandidate) { break }
        if ($remainingMs -le 0 -or $jobSnapshot.RootExited -or $jobSnapshot.Complete -or $jobSnapshot.Stable -or
            $jobSnapshot.FailureReason -notin @('race','incomplete')) { break }
        Start-Sleep -Milliseconds ([Math]::Min(50,[int]$remainingMs))
    } while ($true)
    $identityWatch.Stop()
    if (-not $jobIdentityValid -and -not $conhostCandidate) {
        $reason = if ([string]$jobSnapshot.FailureReason -cin @('none','job-query','root-exited','race','incomplete','root-missing','invalid','unknown')) { [string]$jobSnapshot.FailureReason } else { 'unknown' }
        Write-Host ('STCVRC_HOST_JOB_IDENTITY_FAILURE reason={0} complete={1} stable={2} rootExited={3} members={4} elapsed_ms={5}' -f $reason,[bool]$jobSnapshot.Complete,[bool]$jobSnapshot.Stable,[bool]$jobSnapshot.RootExited,@($jobSnapshot.ProcessIds).Count,$identityWatch.ElapsedMilliseconds)
        throw 'Host exercise process job identity is ambiguous.'
    }
    $identityStage = 'host-snapshot'
    try {
        $processId = [int]$jobSnapshot.RootProcessId
        $rows = @(Get-CvrRuntimeProcessSnapshot | Where-Object { [int]$_.ProcessId -eq $processId })
        if ($rows.Count -ne 1 -or
            [IO.Path]::GetFullPath([string]$rows[0].ExecutablePath) -ine [IO.Path]::GetFullPath($Path) -or
            [string]$rows[0].Name -ine [IO.Path]::GetFileName($Path) -or
            $null -eq $rows[0].CreationUtc -or
            $rows[0].CreationUtc -lt $LaunchStartedUtc.AddSeconds(-3) -or
            $rows[0].CreationUtc -gt [DateTime]::UtcNow.AddSeconds(1)) {
            throw 'Host exercise process start identity is invalid.'
        }
        $identityStage = 'host-owner'
        $ownerSid = Get-CvrRuntimeProcessOwnerSid -Process $rows[0]
        if ($ownerSid -cne $ExpectedOwnerSid) { throw 'Host exercise process owner differs from the current operator.' }
        $conhostBefore = $null
        if ($conhostCandidate) {
            $conhostBefore = Get-CvrIdleHostExerciseConhostIdentity -NativeProcess $NativeProcess -Snapshot $jobSnapshot -ExpectedOwnerSid $ExpectedOwnerSid
        }
        $identityStage = 'host-acl'
        $aclSha = Get-CvrRuntimeProbeAclSha -Path $Path
        $expected = [PSCustomObject]@{
            processId = $processId
            imagePath = [IO.Path]::GetFullPath($Path)
            imageName = [IO.Path]::GetFileName($Path)
            sha256 = $Sha256.ToLowerInvariant()
            aclSha256 = $aclSha
        }
        $identityStage = 'host-probe'
        $verified = Assert-CvrRuntimeProbeProcess -Expected $expected -CanonicalPath ([string]$expected.imagePath) -ExpectedOwnerSid $ExpectedOwnerSid -IdentityTrace -DiagnosticFirstCreationUtc $rows[0].CreationUtc -DiagnosticJob $NativeProcess
        if ($conhostBefore) {
            $afterSnapshot = Get-CvrNativeJobProcessIdSnapshot -NativeProcess $NativeProcess
            $conhostAfter = Get-CvrIdleHostExerciseConhostIdentity -NativeProcess $NativeProcess -Snapshot $afterSnapshot -ExpectedOwnerSid $ExpectedOwnerSid
            if ($conhostAfter.ProcessId -ne $conhostBefore.ProcessId -or
                $conhostAfter.CreationUtc -ne $conhostBefore.CreationUtc -or
                $conhostAfter.Sha256 -cne $conhostBefore.Sha256 -or
                $conhostAfter.AclSha256 -cne $conhostBefore.AclSha256 -or
                $conhostAfter.OwnerSid -cne $conhostBefore.OwnerSid) { throw 'Host exercise system console identity changed.' }
            Write-Host 'STCVRC_HOST_SYSTEM_CONSOLE_IDENTITY result=PASS parent=True owner=True path=True sha=True acl=True reverified=True'
        }
        return [PSCustomObject]@{
            processId = [int]$verified.ProcessId
            startTimeUtc = [DateTime]$rows[0].CreationUtc
            imagePath = [string]$expected.imagePath
            sha256 = [string]$verified.Sha256
            ownerSid = [string]$ExpectedOwnerSid
            aclSha256 = [string]$verified.AclSha256
        }
    } catch {
        Write-CvrRuntimeIdentityDiagnostic -Stage $identityStage -ErrorRecord $_
        throw
    }
}

function Assert-CvrIdleCoreExerciseReceipt {
    param(
        [Parameter(Mandatory)][object]$Verification,
        [Parameter(Mandatory)][object]$Context,
        [Parameter(Mandatory)][ValidateSet('candidate','recovery')][string]$Phase,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$Challenge,
        [Parameter(Mandatory)][DateTime]$StartedUtc,
        [Parameter(Mandatory)][DateTime]$CompletedUtc
    )
    $corePath = if ($Phase -ceq 'candidate') {
        [IO.Path]::GetFullPath((Join-Path ([string]$Context.Capture.installDirectory) 'verge-mihomo.exe'))
    } else {
        [IO.Path]::GetFullPath((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'clash-verge-service\cores\verge-mihomo.exe'))
    }
    $coreSha = if ($Phase -ceq 'candidate') { [string]$Context.ExpectedPins.candidateCore } else { [string]$Context.ExpectedPins.serviceCore }
    $expectedOwnerSid = [string]$Context.Capture.rollbackState.observer.ownerSid
    $currentOwnerSid = [string](Get-CvrRuntimeCurrentProcessOwner).Sid
    $expectedServerPath = [IO.Path]::GetFullPath((Join-Path $PSHOME 'powershell.exe'))
    $core = $Verification.PSObject.Properties['coreProcess']
    $server = $Verification.PSObject.Properties['serverProcess']
    $cleanup = $Verification.PSObject.Properties['cleanup']
    $schema = $Verification.PSObject.Properties['schemaVersion']
    $probes = @($Verification.probes)
    if ($StartedUtc.Kind -ne [DateTimeKind]::Utc -or $CompletedUtc.Kind -ne [DateTimeKind]::Utc -or
        $CompletedUtc -lt $StartedUtc -or
        -not $schema -or ($schema.Value -isnot [int] -and $schema.Value -isnot [long]) -or [long]$schema.Value -ne 1 -or
        [string]$Verification.status -cne 'PASS' -or
        [string]$Verification.phase -cne $Phase -or
        [string]$Verification.challenge -cne $Challenge -or
        $expectedOwnerSid -notmatch '^S-\d(-\d+)+$' -or $currentOwnerSid -cne $expectedOwnerSid -or
        [string]$Verification.sourceManifestSha256 -ine [string]$Context.SourceManifestSha256 -or
        $Verification.tunEnabled -isnot [bool] -or $Verification.tunEnabled -or
        $Verification.startedAtUtc -isnot [DateTime] -or $Verification.startedAtUtc -lt $StartedUtc -or $Verification.startedAtUtc -gt $CompletedUtc -or
        $Verification.completedAtUtc -isnot [DateTime] -or $Verification.completedAtUtc -lt $StartedUtc -or $Verification.completedAtUtc -gt $CompletedUtc -or
        -not $core -or $core.Value -isnot [PSCustomObject] -or
        ($core.Value.processId -isnot [int] -and $core.Value.processId -isnot [long]) -or [long]$core.Value.processId -le 0 -or
        $core.Value.startTimeUtc -isnot [DateTime] -or $core.Value.startTimeUtc -lt $StartedUtc -or $core.Value.startTimeUtc -gt $CompletedUtc -or
        [IO.Path]::GetFullPath([string]$core.Value.imagePath) -ine $corePath -or
        [string]$core.Value.sha256 -cne $coreSha -or
        [string]$core.Value.ownerSid -cne $expectedOwnerSid -or
        [string]$core.Value.aclSha256 -notmatch '^[0-9a-f]{64}$' -or
        -not $server -or $server.Value -isnot [PSCustomObject] -or
        ($server.Value.processId -isnot [int] -and $server.Value.processId -isnot [long]) -or [long]$server.Value.processId -le 0 -or
        [int]$server.Value.processId -eq [int]$core.Value.processId -or
        $server.Value.startTimeUtc -isnot [DateTime] -or $server.Value.startTimeUtc -lt $StartedUtc -or $server.Value.startTimeUtc -gt $CompletedUtc -or
        [IO.Path]::GetFullPath([string]$server.Value.imagePath) -ine $expectedServerPath -or
        [string]$server.Value.ownerSid -cne $expectedOwnerSid -or
        [string]$server.Value.sha256 -notmatch '^[0-9a-f]{64}$' -or
        (Get-FileHash -LiteralPath $expectedServerPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne [string]$server.Value.sha256 -or
        [string]$server.Value.aclSha256 -notmatch '^[0-9a-f]{64}$' -or
        -not $cleanup -or $cleanup.Value -isnot [PSCustomObject] -or
        $cleanup.Value.coreTreeStopped -isnot [bool] -or -not $cleanup.Value.coreTreeStopped -or
        $cleanup.Value.serverTreeStopped -isnot [bool] -or -not $cleanup.Value.serverTreeStopped -or
        $cleanup.Value.listenersReleased -isnot [bool] -or -not $cleanup.Value.listenersReleased -or
        $cleanup.Value.temporaryStateRemoved -isnot [bool] -or -not $cleanup.Value.temporaryStateRemoved -or
        $probes.Count -ne 2) {
        throw 'Host exercise receipt does not bind the expected owner, core, challenge, probes and cleanup.'
    }
    $expectedHttpSha = Get-CvrRuntimeProbeSha256 -Bytes ([Text.UTF8Encoding]::new($false,$true).GetBytes('STCVRC-ISSUE135-' + $Challenge))
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($probe in $probes) {
        $protocol = [string]$probe.protocol
        $responseSha = [string]$probe.responseSha256
        if ($protocol -cnotin @('dns','http') -or
            -not $seen.Add($protocol) -or
            $probe.passed -isnot [bool] -or -not $probe.passed -or
            ($probe.processId -isnot [int] -and $probe.processId -isnot [long]) -or
            [int]$probe.processId -ne [int]$core.Value.processId -or
            ($probe.listenerOwnerPid -isnot [int] -and $probe.listenerOwnerPid -isnot [long]) -or
            [int]$probe.listenerOwnerPid -ne [int]$core.Value.processId -or
            [string]$probe.coreSha256 -cne $coreSha -or
            $responseSha -notmatch '^[0-9a-f]{64}$' -or
            ($protocol -ceq 'http' -and
                (($probe.targetListenerOwnerPid -isnot [int] -and $probe.targetListenerOwnerPid -isnot [long]) -or
                    [int]$probe.targetListenerOwnerPid -ne [int]$server.Value.processId -or $responseSha -cne $expectedHttpSha)) -or
            $probe.observedAtUtc -isnot [DateTime] -or
            $probe.observedAtUtc -lt $StartedUtc -or $probe.observedAtUtc -gt $CompletedUtc) {
            throw 'Host exercise receipt contains invalid DNS or HTTP evidence.'
        }
    }
    if (-not $seen.Contains('dns') -or -not $seen.Contains('http')) { throw 'Host exercise receipt omitted a required loopback probe.' }
    return [PSCustomObject]@{
        status = 'PASS'
        phase = $Phase
        challenge = $Challenge
        coreProcessId = [int]$core.Value.processId
        coreStartTimeUtc = [DateTime]$core.Value.startTimeUtc
        coreSha256 = $coreSha
        protocols = [string[]]@('dns','http')
        tunEnabled = [bool]$false
        cleanupConfirmed = [bool]$true
        verifiedAtUtc = $CompletedUtc
    }
}
function Test-CvrIdleHostExerciseListener {
    param([ValidateSet('tcp','udp')][string]$Transport,[int]$Port)
    try {
        if ($Transport -ceq 'tcp') {
            return @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop).Count -gt 0
        }
        return @(Get-NetUDPEndpoint -LocalPort $Port -ErrorAction Stop).Count -gt 0
    } catch {
        if ($_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound -and
            [string]$_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { return $false }
        throw
    }
}

function Get-CvrIdleHostServerSource {
@'
param(
    [Parameter(Mandatory=$true)][int]$Port,
    [Parameter(Mandatory=$true)][string]$Challenge,
    [Parameter(Mandatory=$true)][string]$HostName,
    [Parameter(Mandatory=$true)][string]$BodyBase64,
    [Parameter(Mandatory=$true)][string]$ReadyPath,
    [Parameter(Mandatory=$true)][string]$StatusPath
)
$ErrorActionPreference = 'Stop'
$listener = $null
$client = $null
$reader = $null
$exitCode = 0
function Set-CvrHostServerStatus([string]$Value) {
    try { [IO.File]::WriteAllText($StatusPath,$Value,[Text.Encoding]::ASCII) } catch {}
}
$serverStage = 'listen'
Set-CvrHostServerStatus 'entered'
try {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$Port)
    $listener.Server.ExclusiveAddressUse = $true
    $listener.Start()
    $serverStage = 'ready'
    [IO.File]::WriteAllText($ReadyPath,("READY:" + $Challenge),[Text.Encoding]::ASCII)
    Set-CvrHostServerStatus 'ready'
    $serverStage = 'accept'
    $client = $listener.AcceptTcpClient()
    $serverStage = 'request'
    $client.ReceiveTimeout = 5000
    $client.SendTimeout = 5000
    if (-not [Net.IPAddress]::IsLoopback($client.Client.RemoteEndPoint.Address)) { throw 'remote' }
    $stream = $client.GetStream()
    $reader = [IO.StreamReader]::new($stream,[Text.Encoding]::ASCII,$false,1024,$true)
    $requestLine = $reader.ReadLine()
    $request = [regex]::Match([string]$requestLine,'^GET ([^ ]{1,2048}) HTTP/1\.[01]$')
    $headers = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $headerBytes = 0
    $headerCount = 0
    while ($true) {
        $line = $reader.ReadLine()
        if ($null -eq $line) { throw 'headers' }
        $headerBytes += $line.Length + 2
        if ($headerBytes -gt 16384 -or $headerCount -gt 64) { throw 'headers' }
        if ($line.Length -eq 0) { break }
        $header = [regex]::Match($line,'^([^:]{1,128}):[ \t]*(.{0,4096})$')
        if (-not $header.Success -or $headers.ContainsKey($header.Groups[1].Value)) { throw 'headers' }
        $headers.Add($header.Groups[1].Value,$header.Groups[2].Value)
        $headerCount++
    }
    $requestPath = ''
    $requestHost = [string]$headers['Host']
    if ($request.Success) {
        $target = [string]$request.Groups[1].Value
        if ($target.StartsWith('/',[StringComparison]::Ordinal)) {
            $requestPath = $target
        } else {
            $targetUri = [Uri]::new($target,[UriKind]::Absolute)
            $requestPath = $targetUri.PathAndQuery
            if ([string]$targetUri.Host -ine $HostName -or [int]$targetUri.Port -ne $Port) { throw 'target' }
        }
    }
    $valid = $request.Success -and
        $requestPath -ceq ('/' + $Challenge) -and
        $requestHost -ieq ('{0}:{1}' -f $HostName,$Port) -and
        $headers.ContainsKey('X-CVR-Probe-Challenge') -and
        [string]$headers['X-CVR-Probe-Challenge'] -ceq $Challenge
    if (-not $valid) { throw 'challenge' }
    $bytes = [Convert]::FromBase64String($BodyBase64)
    $crlf = [string][char]13 + [string][char]10
    $headerText = 'HTTP/1.1 200 OK' + $crlf +
        ('Content-Length: {0}' -f $bytes.Length) + $crlf +
        'Content-Type: application/octet-stream' + $crlf +
        'Connection: close' + $crlf + $crlf
    $head = [Text.Encoding]::ASCII.GetBytes($headerText)
    $serverStage = 'response'
    $stream.Write($head,0,$head.Length)
    $stream.Write($bytes,0,$bytes.Length)
    $stream.Flush()
    Set-CvrHostServerStatus 'complete'
} catch {
    Set-CvrHostServerStatus ('failed-' + $serverStage)
    $exitCode = 2
} finally {
    if ($reader) { try { $reader.Dispose() } catch { $exitCode = 2 } }
    if ($client) { try { $client.Close() } catch { $exitCode = 2 } }
    if ($listener) {
        try { $listener.Stop() } catch { $exitCode = 2 }
    }
}
exit $exitCode
'@
}

function Read-CvrIdleHostServerStatus([string]$Path) {
    try {
        Assert-CvrRuntimeProbeNoReparsePath -Path $Path
        $null = Assert-CvrIdleCaptureAcl -Path $Path
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.Length -gt 32) { return 'unknown' }
        $status = [IO.File]::ReadAllText($Path,[Text.Encoding]::ASCII)
        if ($status -cin @('not-entered','entered','ready','complete','failed-listen','failed-ready','failed-accept','failed-request','failed-response')) { return $status }
    } catch {}
    return 'unknown'
}

function Invoke-CvrIdleHostCoreExercise {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context,
        [Parameter(Mandatory)][ValidateSet('candidate','recovery')][string]$Phase,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$Challenge,
        [AllowEmptyCollection()][Collections.Generic.List[object]]$NativeIntervals,
        [AllowEmptyCollection()][Collections.Generic.List[object]]$PhaseBoundaries
    )
    if ($null -eq $NativeIntervals) { $NativeIntervals = [Collections.Generic.List[object]]::new() }
    if ($null -eq $PhaseBoundaries) { $PhaseBoundaries = [Collections.Generic.List[object]]::new() }
    Initialize-CvrRuntimeProcessContainment
    $stageRoot = [IO.Path]::GetFullPath([string]$Context.StageRoot)
    $manifestSha = [string]$Context.SourceManifestSha256
    $binding = Get-CvrIdlePackageStageBinding -StageRoot $stageRoot -ExpectedStageRoot $stageRoot -ExpectedPackageManifestSha256 $manifestSha
    $coreNative = $null
    $serverNative = $null
    $serverStatusPath = $null
    $serverExitCode = 'unknown'
    $serverRootExited = 'unknown'
    $serverDeadlineWatch = $null
    $coreDeadlineWatch = $null
    $startedUtc = [DateTime]::UtcNow
    $coreStartedUtc = $null
    $challenge = $Challenge
    $workDirectory = $null
    $receipt = $null
    $stopFailure = $null
    $failure = $null
    $hostExerciseStep = 'stage-binding'
    $coreStopped = $true
    $serverStopped = $true
    $listenersReleased = $false
    $temporaryStateRemoved = $false
    $tcpPorts = [Collections.Generic.List[int]]::new()
    $udpPorts = [Collections.Generic.List[int]]::new()
    $probeHandleKeys = @($script:cvrRuntimeProbeTargetHandles.Keys)
    $probeReleaseFailed = $false
    try {
        if ([string]$binding.SourceManifestSha256 -ine $manifestSha -or
            $manifestSha -notmatch '^[0-9a-f]{64}$') {
            throw 'Host exercise stage manifest pin changed.'
        }
        $hostExerciseStep = 'core-precheck'
        $manifestPath = Join-Path $stageRoot 'source-manifest.json'
        $manifest = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($manifestPath, [Text.UTF8Encoding]::new($false,$true))) -ErrorAction Stop
        $coreManifestEntries = @($manifest.files | Where-Object { [string]$_.path -ceq 'payload/verge-mihomo.exe' })
        if ($coreManifestEntries.Count -ne 1 -or
            [string]$Context.ExpectedPins.candidateCore -ine [string]$coreManifestEntries[0].sha256) {
            throw 'Host exercise candidate core differs from the verified stage.'
        }
        $corePath = if ($Phase -ceq 'candidate') {
            [IO.Path]::GetFullPath((Join-Path ([string]$Context.Capture.installDirectory) 'verge-mihomo.exe'))
        } else {
            [IO.Path]::GetFullPath([string]$Context.Capture.corePair.service.path)
        }
        if ($probeHandleKeys -contains $corePath) { throw 'Host exercise core already has an outstanding probe handle.' }
        $coreSha = if ($Phase -ceq 'candidate') {
            [string]$Context.ExpectedPins.candidateCore
        } else {
            [string]$Context.ExpectedPins.serviceCore
        }
        $allowedCorePath = if ($Phase -ceq 'candidate') { $corePath } else {
            [IO.Path]::GetFullPath((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'clash-verge-service\cores\verge-mihomo.exe'))
        }
        if ($coreSha -notmatch '^[0-9a-f]{64}$' -or
            $corePath -ine $allowedCorePath -or
            -not (Test-Path -LiteralPath $corePath -PathType Leaf) -or
            (Get-FileHash -LiteralPath $corePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $coreSha) {
            throw 'Host exercise core path or digest differs from the verified target.'
        }
        $null = Assert-CvrRuntimeProbeNoReparsePath -Path $corePath
        $originalCoreSddl = (Get-Acl -LiteralPath $corePath -ErrorAction Stop).Sddl
        $owner = Get-CvrRuntimeCurrentProcessOwner
        if (-not $owner.Sid -or [string]$owner.Sid -notmatch '^S-\d(-\d+)+$') { throw 'Host exercise process owner is unavailable.' }
        $localRoot = [IO.Path]::GetFullPath((Join-Path $stageRoot 'local'))
        $null = Assert-CvrIdleCaptureAcl -Path $localRoot -Directory
        if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($localRoot)) -ine $stageRoot) { throw 'Host exercise local root is invalid.' }
        $workDirectory = Join-Path $localRoot ('host-exercise-' + [Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $workDirectory -ErrorAction Stop
        $null = Set-CvrIdleCaptureAcl -Path $workDirectory -Directory
        $null = Assert-CvrIdleCaptureAcl -Path $workDirectory -Directory

        $hostExerciseStep = 'fixture-setup'
        $usedPorts = [Collections.Generic.HashSet[int]]::new()
        $mixedPort = Get-CvrIdleHostExercisePort -UsedPorts $usedPorts -Transport tcp
        $dnsPort = Get-CvrIdleHostExercisePort -UsedPorts $usedPorts -Transport udp
        $serverPort = Get-CvrIdleHostExercisePort -UsedPorts $usedPorts -Transport tcp
        $tcpPorts.Add($mixedPort); $tcpPorts.Add($serverPort); $udpPorts.Add($dnsPort)
        $body = 'STCVRC-ISSUE135-' + $challenge
        $bodyBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($body)
        $bodySha = Get-CvrRuntimeProbeSha256 -Bytes $bodyBytes
        $hostName = 'cvr-' + $challenge + '.invalid'
        $config = @'
mixed-port: {0}
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: silent
ipv6: false
find-process-mode: strict
tun:
  enable: false
hosts:
  "{2}": 127.0.0.1
dns:
  enable: true
  listen: "127.0.0.1:{1}"
  enhanced-mode: redir-host
  use-hosts: true
  nameserver:
    - "127.0.0.1:9"
proxies: []
proxy-groups: []
rules:
  - MATCH,DIRECT
'@ -f $mixedPort,$dnsPort,$hostName
        $configPath = Join-Path $workDirectory 'config.yaml'
        $serverScriptPath = Join-Path $workDirectory 'loopback-http.ps1'
        $readyPath = Join-Path $workDirectory 'listener.ready'
        $serverStatusPath = Join-Path $workDirectory 'server.status'
        New-CvrIdleHostProtectedFile -Path $serverStatusPath -Bytes ([Text.Encoding]::ASCII.GetBytes('not-entered'))
        New-CvrIdleHostProtectedFile -Path $configPath -Bytes ([Text.UTF8Encoding]::new($false,$true).GetBytes($config))
        $serverSource = Get-CvrIdleHostServerSource
        New-CvrIdleHostProtectedFile -Path $serverScriptPath -Bytes ([Text.UTF8Encoding]::new($false,$true).GetBytes($serverSource))

        $powershellPath = [IO.Path]::GetFullPath((Join-Path $PSHOME 'powershell.exe'))
        if ([IO.Path]::GetDirectoryName($powershellPath) -ine [IO.Path]::GetFullPath($PSHOME)) { throw 'Host exercise server executable path is invalid.' }
        $powershellSha = (Get-FileHash -LiteralPath $powershellPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $serverStartedUtc = [DateTime]::UtcNow
        $serverDeadlineWatch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $serverNative = Start-CvrNativeJobProcess -Role 'fixture-server' -FilePath $powershellPath -ExpectedSha256 $powershellSha -ArgumentList @(
                '-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$serverScriptPath,
                '-Port',[string]$serverPort,'-Challenge',$challenge,'-HostName',$hostName,'-BodyBase64',[Convert]::ToBase64String($bodyBytes),'-ReadyPath',$readyPath,'-StatusPath',$serverStatusPath
            ) -WorkingDirectory $workDirectory -DeadlineWatch $serverDeadlineWatch -DeadlineMilliseconds 30000 -CleanupTimeoutMilliseconds 10000
            $serverStopped = $false
        } catch {
            $serverStopped = $_.Exception -is [Stcvrc.CvrNativeProcessException] -and [bool]$_.Exception.TreeStopped
            throw
        }
        $hostExerciseStep = 'server-identity'
        $serverProcess = Get-CvrIdleHostExerciseProcessIdentity -NativeProcess $serverNative -Path $powershellPath -Sha256 $powershellSha -LaunchStartedUtc $serverStartedUtc -ExpectedOwnerSid ([string]$owner.Sid)
        $hostExerciseStep = 'server-ready'
        $serverDeadline = [DateTime]::UtcNow.AddSeconds(10)
        while ([DateTime]::UtcNow -lt $serverDeadline) {
            if (Test-Path -LiteralPath $readyPath -PathType Leaf) { break }
            Start-Sleep -Milliseconds 50
        }
        if (-not (Test-Path -LiteralPath $readyPath -PathType Leaf) -or
            [IO.File]::ReadAllText($readyPath,[Text.Encoding]::ASCII) -cne ('READY:' + $challenge)) {
            throw 'Host exercise HTTP listener did not reach ready state.'
        }
        $hostExerciseStep = 'server-listener'
        $serverListener = Assert-CvrRuntimeProbeListener -Transport 'tcp' -Address '127.0.0.1' -Port $serverPort -ExpectedProcessId ([int]$serverProcess.processId)
        if ([int]$serverListener.OwnerProcessId -ne [int]$serverProcess.processId) { throw 'Host exercise listener is not owned by its bounded server process.' }

        $hostExerciseStep = 'core-precheck'
        $existingCores = @(Get-CvrRuntimeProcessSnapshot | Where-Object { [string]$_.Name -match '^(?i:verge-mihomo|verge-mihomo-alpha)\.exe$' })
        if ($existingCores.Count -ne 0) { throw 'Host exercise refused an existing CVR core process.' }
        $coreShaBefore = (Get-FileHash -LiteralPath $corePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $hostExerciseStep = 'core-start'
        $coreStartedUtc = [DateTime]::UtcNow
        $coreDeadlineWatch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $coreNative = Start-CvrNativeJobProcess -Role 'fixture-helper' -DetachedConsole -FilePath $corePath -ExpectedSha256 $coreSha -ArgumentList @('-d',$workDirectory,'-f',$configPath) -WorkingDirectory $workDirectory -DeadlineWatch $coreDeadlineWatch -DeadlineMilliseconds 30000 -CleanupTimeoutMilliseconds 10000
            $coreStopped = $false
        } catch {
            $coreStopped = $_.Exception -is [Stcvrc.CvrNativeProcessException] -and [bool]$_.Exception.TreeStopped
            throw
        }
        $hostExerciseStep = 'core-identity'
        $coreProcess = Get-CvrIdleHostExerciseProcessIdentity -NativeProcess $coreNative -Path $corePath -Sha256 $coreSha -LaunchStartedUtc $coreStartedUtc -ExpectedOwnerSid ([string]$owner.Sid)

        $dnsProbe = [PSCustomObject]@{
            protocol = 'dns'; address = '127.0.0.1'; port = $dnsPort; questionName = $hostName
            expectedAddress = '127.0.0.1'; timeoutMs = 5000
        }
        $httpProbe = [PSCustomObject]@{
            protocol = 'http'; proxyAddress = '127.0.0.1'; proxyPort = $mixedPort
            url = ("http://{0}:{1}/{2}" -f $hostName,$serverPort,$challenge)
            expectedStatus = 200; expectedBodySha256 = $bodySha; timeoutMs = 10000
        }
        $probeStartedUtc = [DateTime]::UtcNow
        $hostExerciseStep = 'dns-probe'
        $dnsEvidence = Invoke-CvrRuntimeProbeDns -Probe $dnsProbe -CoreProcessId ([int]$coreProcess.processId)
        $hostExerciseStep = 'http-probe'
        $httpEvidence = Invoke-CvrRuntimeProbeHttp -Probe $httpProbe -CoreProcessId ([int]$coreProcess.processId) -Challenge $challenge
        $hostExerciseStep = 'server-complete'
        $serverCompletion = Complete-CvrNativeJobProcess -NativeProcess $serverNative -OperationTimeoutMilliseconds 5000
        $probeCompletedUtc = [DateTime]::UtcNow
        $hostExerciseStep = 'core-recheck'
        $coreAfter = Get-CvrIdleHostExerciseProcessIdentity -NativeProcess $coreNative -Path $corePath -Sha256 $coreSha -LaunchStartedUtc $coreStartedUtc -ExpectedOwnerSid ([string]$owner.Sid)
        if ($coreAfter.processId -ne $coreProcess.processId -or
            $coreAfter.startTimeUtc -ne $coreProcess.startTimeUtc -or
            (Get-FileHash -LiteralPath $corePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $coreShaBefore -or
            (Get-Acl -LiteralPath $corePath -ErrorAction Stop).Sddl -cne $originalCoreSddl) {
            throw 'Host exercise core identity changed during loopback traffic.'
        }
        $hostExerciseStep = 'receipt'
        $receipt = [PSCustomObject]@{
            schemaVersion = 1
            status = 'PASS'
            phase = $Phase
            sourceManifestSha256 = $manifestSha
            challenge = $challenge
            tunEnabled = [bool]$false
            coreProcess = $coreProcess
            serverProcess = $serverProcess
            probes = @(
                [PSCustomObject]@{ protocol='dns'; passed=[bool]$true; observedAtUtc=([DateTimeOffset]::FromUnixTimeMilliseconds([long]$dnsEvidence.ObservedAtUtcMs).UtcDateTime); processId=[int]$dnsEvidence.ProcessId; coreSha256=$coreSha; listenerOwnerPid=[int]$dnsEvidence.ProcessId; responseSha256=[string]$dnsEvidence.ResponseSha256 }
                [PSCustomObject]@{ protocol='http'; passed=[bool]$true; observedAtUtc=([DateTimeOffset]::FromUnixTimeMilliseconds([long]$httpEvidence.ObservedAtUtcMs).UtcDateTime); processId=[int]$httpEvidence.ProcessId; coreSha256=$coreSha; listenerOwnerPid=[int]$httpEvidence.ProcessId; targetListenerOwnerPid=[int]$serverListener.OwnerProcessId; responseSha256=[string]$httpEvidence.ResponseSha256 }
            )
        }
    } catch {
        $hostFailureRecord = $_
        if ($hostExerciseStep -ceq 'server-identity' -and $serverNative) {
            try {
                $serverSnapshot = Get-CvrNativeJobProcessSnapshot -NativeProcess $serverNative
                $serverRootExited = [string][bool]$serverSnapshot.RootExited
                if ($serverSnapshot.RootExited -and $serverSnapshot.HasExitCode) { $serverExitCode = [string][int]$serverSnapshot.ExitCode }
            } catch {}
        }
        $failure = $hostFailureRecord.Exception.GetBaseException()
        $failureRole = 'unknown'
        $failureLine = 0
        $failureFile = [IO.Path]::GetFileName([string]$hostFailureRecord.InvocationInfo.ScriptName)
        if ($failureFile -cin @('windows_idle_target_runtime.ps1','windows_idle_runtime_probes.ps1','windows_native_waits.ps1')) {
            $failureRole = $failureFile
            $failureLine = [int]$hostFailureRecord.InvocationInfo.ScriptLineNumber
        }
        $failureType = $failure.GetType().Name
        if ($failureType -notmatch '^[A-Za-z][A-Za-z0-9]{0,79}$') { $failureType = 'unknown' }
        Write-Host ('STCVRC_HOST_EXERCISE_FAILURE phase={0} step={1} type={2} role={3} line={4}' -f $Phase,$hostExerciseStep,$failureType,$failureRole,$failureLine)
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $failure) {
            $stopFailure = $failure
            Set-CvrRuntimeStopUnconfirmed
        }
    } finally {
        if ($coreNative) {
            try {
                $coreStop = Stop-CvrNativeProcessTree -NativeProcess $coreNative
                $coreStopped = [bool]$coreStop.confirmed
                if (-not $coreStopped -and $coreStop.exception -and $null -eq $stopFailure) { $stopFailure = $coreStop.exception }
            } catch {
                $coreStopped = $false
                if ($null -eq $stopFailure) { $stopFailure = $_.Exception.GetBaseException() }
            }
        }
        if ($serverNative) {
            try {
                $serverStop = Stop-CvrNativeProcessTree -NativeProcess $serverNative
                $serverStopped = [bool]$serverStop.confirmed
                if (-not $serverStopped -and $serverStop.exception -and $null -eq $stopFailure) { $stopFailure = $serverStop.exception }
            } catch {
                $serverStopped = $false
                if ($null -eq $stopFailure) { $stopFailure = $_.Exception.GetBaseException() }
            }
        }
        if ($failure -and $hostExerciseStep -ceq 'server-identity' -and $serverStopped -and $serverStatusPath) {
            $serverStatus = Read-CvrIdleHostServerStatus -Path $serverStatusPath
            Write-Host ('STCVRC_HOST_SERVER_EXIT rootExited={0} exitCode={1} stage={2}' -f $serverRootExited,$serverExitCode,$serverStatus)
        }
        if ($coreStopped -and $serverStopped -and $null -eq $stopFailure) {
            try {
                foreach ($port in $tcpPorts) {
                    if (Test-CvrIdleHostExerciseListener -Transport tcp -Port $port) { throw 'listener-active' }
                }
                foreach ($port in $udpPorts) {
                    if (Test-CvrIdleHostExerciseListener -Transport udp -Port $port) { throw 'listener-active' }
                }
                $listenersReleased = $true
            } catch { $listenersReleased = $false }
        }
        if ($workDirectory -and $coreStopped -and $serverStopped -and $null -eq $stopFailure -and $listenersReleased) {
            try {
                $workItem = Get-Item -LiteralPath $workDirectory -Force -ErrorAction Stop
                if (-not $workItem.PSIsContainer -or
                    (([int]$workItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
                    [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($workDirectory)) -ine [IO.Path]::GetFullPath((Join-Path $stageRoot 'local'))) {
                    throw 'temp-path'
                }
                Remove-Item -LiteralPath $workDirectory -Recurse -Force -ErrorAction Stop
                $temporaryStateRemoved = -not (Test-Path -LiteralPath $workDirectory)
            } catch { $temporaryStateRemoved = $false }
        }
        if ($coreStartedUtc) {
            $endedUtc = [DateTime]::UtcNow
            $NativeIntervals.Add([PSCustomObject]@{ phase=('issue135-' + $Phase); startUtc=$coreStartedUtc; endUtc=$endedUtc })
            $PhaseBoundaries.Add([PSCustomObject]@{ phase=('host-exercise-' + $Phase); startUtc=$coreStartedUtc; endUtc=$endedUtc })
        }
        foreach ($key in @($script:cvrRuntimeProbeTargetHandles.Keys)) {
            if ($key -in $probeHandleKeys) { continue }
            try {
                $script:cvrRuntimeProbeTargetHandles[$key].Dispose()
                $script:cvrRuntimeProbeTargetHandles.Remove($key)
            } catch { $probeReleaseFailed = $true }
        }
        if ($probeReleaseFailed) { Set-CvrRuntimeStopUnconfirmed }
        foreach ($handle in @($binding.OpenFiles)) { if ($handle) { try { $handle.Dispose() } catch {} } }
        if ($coreDeadlineWatch) { $coreDeadlineWatch.Stop() }
        if ($serverDeadlineWatch) { $serverDeadlineWatch.Stop() }
    }
    $completedUtc = [DateTime]::UtcNow
    if ($null -ne $stopFailure -or -not $coreStopped -or -not $serverStopped) {
        Set-CvrRuntimeStopUnconfirmed
        if ($stopFailure -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$stopFailure.TreeStopped) { throw $stopFailure }
        $stopRole = if (-not $coreStopped) { 'fixture-helper' } else { 'fixture-server' }
        $stopWatch = if (-not $coreStopped) { $coreDeadlineWatch } else { $serverDeadlineWatch }
        $elapsedMs = if ($stopWatch) { [long]$stopWatch.ElapsedMilliseconds } else { 0L }
        throw (New-CvrNativeProcessException -Role $stopRole -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds $elapsedMs)
    }
    if ($probeReleaseFailed) { throw 'Host exercise probe handles could not be released.' }
    if ($failure) { throw $failure }
    if (-not $listenersReleased -or -not $temporaryStateRemoved -or -not $receipt) {
        Set-CvrRuntimeStopUnconfirmed
        throw 'Host exercise cleanup or receipt verification is incomplete.'
    }
    $receipt | Add-Member -NotePropertyName startedAtUtc -NotePropertyValue $startedUtc
    $receipt | Add-Member -NotePropertyName completedAtUtc -NotePropertyValue $completedUtc
    $receipt | Add-Member -NotePropertyName cleanup -NotePropertyValue ([PSCustomObject]@{
        coreTreeStopped=[bool]$coreStopped
        serverTreeStopped=[bool]$serverStopped
        listenersReleased=[bool]$listenersReleased
        temporaryStateRemoved=[bool]$temporaryStateRemoved
    })
    return $receipt
}
