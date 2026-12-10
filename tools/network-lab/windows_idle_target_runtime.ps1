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
    $process = $null
    try {
        $role = "installer-$Version"
        $process = Start-CvrRuntimeJob -Role $role -InstallerArguments $Arguments
        $null = Complete-CvrRuntimeJob -Process $process
        Assert-CvrRuntimeMutationAllowed
        $directory = Get-InstalledCvrDirectory -ExpectedVersion $Version
        Assert-NoService
        Assert-NoCvrProcesses
        return $directory
    } finally {
        try { Close-CvrRuntimeJob -Process $process }
        finally { $script:phaseBoundaries.Add([PSCustomObject]@{ phase="installer-$Version"; startUtc=$started; endUtc=[DateTime]::UtcNow }) }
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
        if ($guiJob.Job.RootHasExited) { throw 'Pinned CVR GUI process exited before overlay started.' }

        $installerJob = Start-CvrRuntimeJob -Role 'installer-2.5.10' -InstallerArguments @('/S','/P','/UPDATE','/NS')
        $installerResult = Complete-CvrRuntimeJob -Process $installerJob
        if (-not $guiJob.Job.RootHasExited) { throw 'Expected the pinned CVR GUI process to exit during overlay.' }
        $guiExitUtc = $guiJob.Job.RootExitUtc
        if ($guiExitUtc -eq [DateTime]::MinValue -or
            $guiExitUtc -lt $installerJob.Job.StartedUtc -or
            $guiExitUtc -ge $installerResult.RootExitUtc) {
            throw 'Expected the pinned CVR GUI process to exit while the overlay installer was running.'
        }
        $guiResult = $guiJob.Job.WaitForTree(5000)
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
    } finally {
        try {
            Close-CvrRuntimeJob -Process $installerJob
        } finally {
            try {
                Close-CvrRuntimeJob -Process $guiJob
            } finally {
                if ($overlayInterval) { $overlayInterval.endUtc = [DateTime]::UtcNow }
                $script:phaseBoundaries.Add([PSCustomObject]@{ phase='overlay-reinstall'; startUtc=$started; endUtc=[DateTime]::UtcNow })
            }
        }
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
        $null = Invoke-CvrRuntimeJob -Role "helper-$HelperVersion-core" -CorePath $installedCore -CoreSha256 $ExpectedSha256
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
    $previousApprovedInputs = $script:approvedCoreHelperInputs
    $script:approvedCoreHelperInputs = @([PSCustomObject]@{ path=[string]$CoreEntry.backup; sha256=[string]$CoreEntry.sha256 })
    try {
        $null = Invoke-CvrRuntimeJob -Role "helper-$Version-service" -CorePath ([string]$CoreEntry.backup) -CoreSha256 ([string]$CoreEntry.sha256)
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
    return (Get-CvrIdleBaselineObservation -Version $Version -InstallDirectory $InstallDirectory -CoreShouldBeRunning $CoreShouldBeRunning -ExpectedProgramFilesCoreSha256 ([string]$ProgramFilesEntry.sha256) -ExpectedServiceCoreSha256 ([string]$CoreEntry.sha256))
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
        throw
    }
}

# Bounded process containment and exact identity stop proof for staged runtime phases.
function Initialize-CvrRuntimeProcessContainment {
    if ($null -eq ('Stcvrc.CvrJobProcess' -as [type])) {
        Add-Type -TypeDefinition @'
namespace Stcvrc
{
    public sealed class CvrJobStartException : System.Exception
    {
        public string Stage { get; private set; }
        public bool StopUnconfirmed { get; private set; }
        public CvrJobStartException(string stage, bool stopUnconfirmed) : base("CVR process start failed at " + stage + ".")
        {
            Stage = stage;
            StopUnconfirmed = stopUnconfirmed;
        }
    }

    public sealed class CvrJobWaitResult
    {
        public bool TimedOut { get; internal set; }
        public bool TreeStopped { get; internal set; }
        public bool RootExited { get; internal set; }
        public bool HasExitCode { get; internal set; }
        public int ExitCode { get; internal set; }
        public uint ActiveProcesses { get; internal set; }
        public string FailureReason { get; internal set; }
        public System.DateTime StartedUtc { get; internal set; }
        public System.DateTime FinishedUtc { get; internal set; }
        public System.DateTime RootExitUtc { get; internal set; }
    }

    public sealed class CvrExistingProcessStopResult
    {
        public string Outcome { get; internal set; }
        public int ErrorCode { get; internal set; }
    }

    public sealed class CvrJobProcess : System.IDisposable
    {
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const uint WAIT_OBJECT_0 = 0;
        private const uint TERMINATION_CODE = 0xE0000001;
        private const int JobObjectBasicAccountingInformation = 1;
        private const int JobObjectExtendedLimitInformation = 9;
        private System.IntPtr _job;
        private System.IntPtr _process;
        private System.IntPtr _thread;
        private readonly int _processId;
        private readonly System.DateTime _startedUtc;
        private bool _disposed;
        private bool _treeStopped;
        private const uint PROCESS_TERMINATE = 0x0001;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint SYNCHRONIZE = 0x00100000;

        private CvrJobProcess(System.IntPtr job, System.IntPtr process, System.IntPtr thread, int processId, System.DateTime startedUtc)
        {
            _job = job; _process = process; _thread = thread; _processId = processId;
            _startedUtc = startedUtc;
        }

        public int RootProcessId { get { return _processId; } }
        public System.DateTime StartedUtc { get { return _startedUtc; } }
        public bool RootHasExited { get { return RootIsSignaled(); } }
        public uint ActiveProcessCount { get { uint active; return TryGetActiveCount(out active) ? active : System.UInt32.MaxValue; } }
        public bool TreeStopped { get { uint active; return _treeStopped && RootIsSignaled() && TryGetActiveCount(out active) && active == 0; } }
        public System.DateTime RootExitUtc
        {
            get { System.DateTime? value = ReadProcessTime(_process, true); return value.HasValue ? value.Value : System.DateTime.MinValue; }
        }

        public static CvrJobProcess Start(string executablePath, string[] arguments, string workingDirectory)
        {
            if (System.String.IsNullOrWhiteSpace(executablePath) || !System.IO.Path.IsPathRooted(executablePath))
                throw new System.ArgumentException("An absolute executable path is required.");
            string fullPath = System.IO.Path.GetFullPath(executablePath);
            if (System.String.IsNullOrWhiteSpace(workingDirectory))
                throw new System.ArgumentException("A working directory is required.");
            string fullWorkingDirectory = System.IO.Path.GetFullPath(workingDirectory);
            System.IntPtr job = CreateJobObjectW(System.IntPtr.Zero, null);
            if (job == System.IntPtr.Zero) throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
            try
            {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                int size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                System.IntPtr memory = System.Runtime.InteropServices.Marshal.AllocHGlobal(size);
                try
                {
                    System.Runtime.InteropServices.Marshal.StructureToPtr(limits, memory, false);
                    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, memory, (uint)size))
                        throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                }
                finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(memory); }

                string commandLine = QuoteArgument(fullPath);
                if (arguments != null) foreach (string argument in arguments) commandLine += " " + QuoteArgument(argument ?? System.String.Empty);
                System.Text.StringBuilder mutableCommandLine = new System.Text.StringBuilder(commandLine);
                STARTUPINFO startup = new STARTUPINFO();
                startup.cb = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(STARTUPINFO));
                PROCESS_INFORMATION info;
                if (!CreateProcessW(fullPath, mutableCommandLine, System.IntPtr.Zero, System.IntPtr.Zero, false,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW, System.IntPtr.Zero, fullWorkingDirectory, ref startup, out info))
                    throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());

                System.DateTime? startedUtc = ReadProcessTime(info.hProcess, false);
                if (!startedUtc.HasValue)
                {
                    bool stopped = TerminateSuspendedRoot(info.hProcess);
                    CloseHandle(info.hThread); CloseHandle(info.hProcess); CloseHandle(job); job = System.IntPtr.Zero;
                    throw new CvrJobStartException("process-identity", !stopped);
                }

                if (!AssignProcessToJobObject(job, info.hProcess))
                {
                    bool stopped = TerminateSuspendedRoot(info.hProcess);
                    CloseHandle(info.hThread); CloseHandle(info.hProcess); CloseHandle(job); job = System.IntPtr.Zero;
                    throw new CvrJobStartException("job-assignment", !stopped);
                }
                uint priorSuspendCount = ResumeThread(info.hThread);
                if (priorSuspendCount != 1)
                {
                    bool stopped = TerminateAssignedJob(job, info.hProcess);
                    CloseHandle(info.hThread); CloseHandle(info.hProcess); CloseHandle(job); job = System.IntPtr.Zero;
                    throw new CvrJobStartException("thread-resume", !stopped);
                }
                return new CvrJobProcess(job, info.hProcess, info.hThread, unchecked((int)info.dwProcessId), startedUtc.Value);
            }
            catch
            {
                if (job != System.IntPtr.Zero) CloseHandle(job);
                throw;
            }
        }

        public CvrJobWaitResult WaitForTree(int timeoutMilliseconds)
        {
            if (_disposed) throw new System.ObjectDisposedException("CvrJobProcess");
            if (timeoutMilliseconds < 1 || timeoutMilliseconds > 120000) throw new System.ArgumentOutOfRangeException("timeoutMilliseconds");
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                uint active;
                if (!TryGetActiveCount(out active)) return TerminateAndWaitCore(false, "job-query");
                if (RootIsSignaled() && active == 0)
                {
                    _treeStopped = true;
                    return MakeResult(false, true, "none", active);
                }
                System.Threading.Thread.Sleep(50);
            }
            return TerminateAndWaitCore(true, "none");
        }

        public CvrJobWaitResult TerminateAndWait()
        {
            if (_disposed) throw new System.ObjectDisposedException("CvrJobProcess");
            return TerminateAndWaitCore(false, "none");
        }

        private CvrJobWaitResult TerminateAndWaitCore(bool timedOut, string priorFailure)
        {
            string failure = priorFailure;
            if ((_job == System.IntPtr.Zero || !TerminateJobObject(_job, TERMINATION_CODE)) && failure == "none")
                failure = "job-termination";
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < 15000)
            {
                uint active;
                if (TryGetActiveCount(out active) && RootIsSignaled() && active == 0)
                {
                    _treeStopped = true;
                    return MakeResult(timedOut, true, failure, active);
                }
                System.Threading.Thread.Sleep(50);
            }
            uint finalActive;
            if (TryGetActiveCount(out finalActive) && RootIsSignaled() && finalActive == 0)
            {
                _treeStopped = true;
                return MakeResult(timedOut, true, failure, finalActive);
            }
            if (failure == "none") failure = "tree-stop-unconfirmed";
            if (!TryGetActiveCount(out finalActive)) finalActive = System.UInt32.MaxValue;
            return MakeResult(timedOut, false, failure, finalActive);
        }

        private CvrJobWaitResult MakeResult(bool timedOut, bool stopped, string failure, uint active)
        {
            CvrJobWaitResult result = new CvrJobWaitResult();
            result.TimedOut = timedOut; result.TreeStopped = stopped; result.RootExited = RootIsSignaled();
            result.ActiveProcesses = active; result.FailureReason = failure;
            result.StartedUtc = _startedUtc; result.FinishedUtc = System.DateTime.UtcNow;
            System.DateTime? exitTime = ReadProcessTime(_process, true);
            result.RootExitUtc = exitTime.HasValue ? exitTime.Value : System.DateTime.MinValue;
            uint code;
            if (result.RootExited && GetExitCodeProcess(_process, out code))
            {
                result.HasExitCode = true; result.ExitCode = unchecked((int)code);
            }
            return result;
        }

        public static CvrExistingProcessStopResult RequestTerminateExisting(int processId, long expectedCreationFileTimeUtc, string expectedImagePath)
        {
            CvrExistingProcessStopResult result = new CvrExistingProcessStopResult();
            result.Outcome = "unavailable";
            result.ErrorCode = 0;
            if (processId <= 0 || expectedCreationFileTimeUtc <= 0 || System.String.IsNullOrWhiteSpace(expectedImagePath))
            {
                result.Outcome = "identity-mismatch";
                return result;
            }
            System.IntPtr process = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, unchecked((uint)processId));
            if (process == System.IntPtr.Zero)
            {
                result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                result.Outcome = result.ErrorCode == 87 ? "not-found" : "unavailable";
                return result;
            }
            try
            {
                FILETIME created, exited, kernel, user;
                if (!GetProcessTimes(process, out created, out exited, out kernel, out user))
                {
                    result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    return result;
                }
                long creationTicks = ((long)created.dwHighDateTime << 32) | created.dwLowDateTime;
                long creationDifference = creationTicks - expectedCreationFileTimeUtc;
                if (creationDifference < 0) creationDifference = -creationDifference;
                // Win32_Process CreationDate is exposed at microsecond precision; tolerate only its sub-microsecond conversion loss.
                if (creationDifference > 10)
                {
                    result.Outcome = "identity-mismatch";
                    return result;
                }
                System.Text.StringBuilder imagePath = new System.Text.StringBuilder(32768);
                uint imagePathLength = (uint)imagePath.Capacity;
                if (!QueryFullProcessImageNameW(process, 0, imagePath, ref imagePathLength))
                {
                    result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    return result;
                }
                string actual = NormalizeImagePath(imagePath.ToString());
                string expected = NormalizeImagePath(expectedImagePath);
                if (!System.String.Equals(actual, expected, System.StringComparison.OrdinalIgnoreCase))
                {
                    result.Outcome = "identity-mismatch";
                    return result;
                }
                if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0)
                {
                    result.Outcome = "already-exited";
                    return result;
                }
                if (!TerminateProcess(process, TERMINATION_CODE))
                {
                    result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0)
                    {
                        result.Outcome = "already-exited";
                        return result;
                    }
                    return result;
                }
                result.Outcome = "request-sent";
                return result;
            }
            finally { CloseHandle(process); }
        }

        private static string NormalizeImagePath(string path)
        {
            if (System.String.IsNullOrWhiteSpace(path)) return System.String.Empty;
            if (path.StartsWith(@"\\?\", System.StringComparison.Ordinal)) path = path.Substring(4);
            return System.IO.Path.GetFullPath(path).TrimEnd(System.IO.Path.DirectorySeparatorChar);
        }

        private bool RootIsSignaled()
        {
            return _process != System.IntPtr.Zero && WaitForSingleObject(_process, 0) == WAIT_OBJECT_0;
        }

        private bool TryGetActiveCount(out uint active)
        {
            active = System.UInt32.MaxValue;
            if (_job == System.IntPtr.Zero) return false;
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
            uint returned;
            int size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            if (!QueryInformationJobObject(_job, JobObjectBasicAccountingInformation, out info, (uint)size, out returned)) return false;
            active = info.ActiveProcesses;
            return true;
        }

        private static bool TerminateSuspendedRoot(System.IntPtr process)
        {
            TerminateProcess(process, TERMINATION_CODE);
            return WaitForSingleObject(process, 5000) == WAIT_OBJECT_0;
        }

        private static bool TerminateAssignedJob(System.IntPtr job, System.IntPtr process)
        {
            TerminateJobObject(job, TERMINATION_CODE);
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < 15000)
            {
                uint active;
                if (QueryActiveCount(job, out active) && WaitForSingleObject(process, 0) == WAIT_OBJECT_0 && active == 0) return true;
                System.Threading.Thread.Sleep(50);
            }
            uint finalActive;
            return QueryActiveCount(job, out finalActive) && WaitForSingleObject(process, 0) == WAIT_OBJECT_0 && finalActive == 0;
        }

        private static bool QueryActiveCount(System.IntPtr job, out uint active)
        {
            active = System.UInt32.MaxValue;
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
            uint returned;
            int size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, out info, (uint)size, out returned)) return false;
            active = info.ActiveProcesses;
            return true;
        }

        private static System.DateTime? ReadProcessTime(System.IntPtr process, bool exitTime)
        {
            if (process == System.IntPtr.Zero) return null;
            FILETIME created, exited, kernel, user;
            if (!GetProcessTimes(process, out created, out exited, out kernel, out user)) return null;
            FILETIME value = exitTime ? exited : created;
            long ticks = ((long)value.dwHighDateTime << 32) | value.dwLowDateTime;
            if (ticks <= 0) return null;
            try { return System.DateTime.FromFileTimeUtc(ticks); } catch { return null; }
        }

        private static string QuoteArgument(string argument)
        {
            if (argument.Length > 0 && argument.IndexOfAny(new char[] { ' ', '\t', '\n', '\v', '"' }) < 0) return argument;
            System.Text.StringBuilder quoted = new System.Text.StringBuilder();
            quoted.Append('"');
            int slashes = 0;
            foreach (char ch in argument)
            {
                if (ch == '\\') { slashes++; continue; }
                if (ch == '"') { quoted.Append('\\', slashes * 2 + 1); quoted.Append('"'); slashes = 0; continue; }
                if (slashes > 0) { quoted.Append('\\', slashes); slashes = 0; }
                quoted.Append(ch);
            }
            if (slashes > 0) quoted.Append('\\', slashes * 2);
            quoted.Append('"');
            return quoted.ToString();
        }

        public void Dispose()
        {
            if (_disposed) return;
            if (!_treeStopped && _job != System.IntPtr.Zero) TerminateAndWaitCore(false, "dispose-cleanup");
            _disposed = true;
            if (_thread != System.IntPtr.Zero) { CloseHandle(_thread); _thread = System.IntPtr.Zero; }
            if (_process != System.IntPtr.Zero) { CloseHandle(_process); _process = System.IntPtr.Zero; }
            if (_job != System.IntPtr.Zero) { CloseHandle(_job); _job = System.IntPtr.Zero; }
        }

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public uint cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public ushort wShowWindow, cbReserved2;
            public System.IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION { public System.IntPtr hProcess, hThread; public uint dwProcessId, dwThreadId; }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct FILETIME { public uint dwLowDateTime, dwHighDateTime; }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public System.UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public System.UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct IO_COUNTERS { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public System.UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
        {
            public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
            public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
        }
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern System.IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "QueryFullProcessImageNameW")]
        private static extern bool QueryFullProcessImageNameW(System.IntPtr process, uint flags, System.Text.StringBuilder imageFileName, ref uint size);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "CreateJobObjectW")]
        private static extern System.IntPtr CreateJobObjectW(System.IntPtr attributes, string name);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(System.IntPtr job, int infoClass, System.IntPtr info, uint length);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(System.IntPtr job, int infoClass, out JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info, uint length, out uint returned);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(System.IntPtr job, System.IntPtr process);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(System.IntPtr thread);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(System.IntPtr job, uint exitCode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(System.IntPtr process, uint exitCode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(System.IntPtr handle, uint milliseconds);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(System.IntPtr process, out uint exitCode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(System.IntPtr process, out FILETIME creation, out FILETIME exit, out FILETIME kernel, out FILETIME user);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(System.IntPtr handle);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "CreateProcessW")]
        private static extern bool CreateProcessW(string app, System.Text.StringBuilder commandLine, System.IntPtr processAttributes, System.IntPtr threadAttributes, bool inheritHandles, uint flags, System.IntPtr environment, string currentDirectory, ref STARTUPINFO startup, out PROCESS_INFORMATION processInformation);
    }
}
'@
    }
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
    Write-Host ("CVR runtime job start role={0} timeoutSeconds={1}" -f $Role,$timeoutSeconds)
    try {
        $job = [Stcvrc.CvrJobProcess]::Start($path,[string[]]$arguments.ToArray(),[IO.Path]::GetDirectoryName($path))
        return [PSCustomObject]@{ Role=$Role; Job=$job; TimeoutSeconds=$timeoutSeconds }
    } catch {
        $startError = $_.Exception.GetBaseException()
        $startStage = 'create-process'
        $startUnconfirmed = $false
        if ($startError.GetType().FullName -ceq 'Stcvrc.CvrJobStartException') {
            if ([string]$startError.Stage -in @('process-identity','job-assignment','thread-resume')) { $startStage = [string]$startError.Stage }
            $startUnconfirmed = [bool]$startError.StopUnconfirmed
            if ($startUnconfirmed) { Set-CvrRuntimeStopUnconfirmed }
        }
        $startType = $startError.GetType().Name
        if ($startType -notmatch '^[A-Za-z][A-Za-z0-9_.]{0,63}$') { $startType = 'OtherException' }
        Write-Host ("CVR runtime job start-failure role={0} stage={1} type={2} stopUnconfirmed={3} hresult=0x{4}" -f $Role,$startStage,$startType,$startUnconfirmed,([int]$startError.HResult).ToString('X8')) -ForegroundColor Red
        throw
    }
}

function Complete-CvrRuntimeJob {
    param([Parameter(Mandatory)]$Process)
    try {
        $result = $Process.Job.WaitForTree([int]$Process.TimeoutSeconds * 1000)
    } catch {
        Set-CvrRuntimeStopUnconfirmed
        $waitError = $_.Exception.GetBaseException()
        $waitType = $waitError.GetType().Name
        if ($waitType -notmatch '^[A-Za-z][A-Za-z0-9_.]{0,63}$') { $waitType = 'OtherException' }
        Write-Host ("CVR runtime job wait-failure role={0} type={1} hresult=0x{2}" -f [string]$Process.Role,$waitType,([int]$waitError.HResult).ToString('X8')) -ForegroundColor Red
        throw 'CVR process-tree wait failed before stop could be proven.'
    }
    $reason = [string]$result.FailureReason
    if ($reason -notin @('none','job-query','job-termination','tree-stop-unconfirmed')) { $reason = 'unknown' }
    $exitCode = if ($result.HasExitCode) { [string][int]$result.ExitCode } else { 'unknown' }
    Write-Host ("CVR runtime job result role={0} timedOut={1} treeStopped={2} rootExited={3} activeProcesses={4} exitCode={5} reason={6}" -f [string]$Process.Role,[bool]$result.TimedOut,[bool]$result.TreeStopped,[bool]$result.RootExited,[uint32]$result.ActiveProcesses,$exitCode,$reason) -ForegroundColor DarkGray
    if (-not $result.TreeStopped) {
        Set-CvrRuntimeStopUnconfirmed
        Write-Host ('CVR process-tree proof rootExited={0} activeProcesses={1} reason={2}' -f $result.RootExited,$result.ActiveProcesses,$reason) -ForegroundColor Red
        throw 'CVR process tree stop was not proven.'
    }
    if ($result.TimedOut) { throw 'Pinned CVR process exceeded its fixed wait and was stopped.' }
    if ($result.FailureReason -cne 'none') { throw 'Pinned CVR process completion could not be fully verified.' }
    if (-not $result.HasExitCode) { throw 'Pinned CVR process exit code is unavailable.' }
    if ($result.ExitCode -ne 0) { throw "Pinned CVR process exited with code $($result.ExitCode)." }
    return $result
}

function Close-CvrRuntimeJob {
    param([AllowNull()]$Process)
    if (-not $Process -or -not $Process.Job) { return }
    try {
        if (-not $Process.Job.TreeStopped) {
            $result = $Process.Job.TerminateAndWait()
            if (-not $result.TreeStopped) {
                Set-CvrRuntimeStopUnconfirmed
                throw 'CVR process-tree cleanup was not proven.'
            }
        }
    } catch {
        Set-CvrRuntimeStopUnconfirmed
        throw
    } finally {
        $Process.Job.Dispose()
    }
}

function Invoke-CvrRuntimeJob {
    param(
        [Parameter(Mandatory)][ValidateSet('installer-2.5.8','installer-2.5.10','helper-2.5.8-core','helper-2.5.8-service','helper-2.5.10-core','helper-2.5.10-service','sc-stop','sc-delete')][string]$Role,
        [string[]]$InstallerArguments = @(),
        [string]$CorePath,
        [string]$CoreSha256
    )
    $process = Start-CvrRuntimeJob -Role $Role -InstallerArguments $InstallerArguments -CorePath $CorePath -CoreSha256 $CoreSha256
    try { return Complete-CvrRuntimeJob -Process $process }
    finally { Close-CvrRuntimeJob -Process $process }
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
    return ,$records.ToArray()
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
            $pid = [int]$row.ProcessId
            if ($known.ContainsKey($pid)) {
                if (-not $row.CreationUtc -or [DateTime]$known[$pid] -ne [DateTime]$row.CreationUtc) {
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
            $known[$pid] = [DateTime]$row.CreationUtc
            $depthByPid[$pid] = [int]$depthByPid[$parentId] + 1
            $null = Assert-CvrRuntimeOwnedProcessRow -Process $row -ServiceRecord $ServiceRecord -CurrentOwner $CurrentOwner
            $identities.Add([PSCustomObject]@{
                ProcessId=$pid; ParentProcessId=$parentId; CreationUtc=[DateTime]$row.CreationUtc
                Name=[string]$row.Name; ExecutablePath=[string]$row.ExecutablePath; Depth=[int]$depthByPid[$pid]
            })
            $added = $true
        }
    }
    return ,$identities.ToArray()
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
