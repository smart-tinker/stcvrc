$ErrorActionPreference = 'Stop'

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_REPOSITORY -ne 'smart-tinker/stcvrc') {
    throw 'This installer smoke is allowed only in the public STCVRC GitHub Actions runner.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The disposable runner must be elevated for the pinned installer.'
}

$uninstallRelative = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge'
$productRelative = 'SOFTWARE\Clash Verge Rev\Clash Verge'
$allowedInstallDirs = @(
    (Join-Path $env:ProgramFiles 'Clash Verge'),
    (Join-Path $env:LOCALAPPDATA 'Clash Verge')
) | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd([char]92) }

foreach ($hive in @('HKLM:', 'HKCU:')) {
    foreach ($relative in @($uninstallRelative, $productRelative)) {
        $key = Join-Path $hive $relative
        if (Test-Path -LiteralPath $key) { throw "Refusing a runner with existing CVR registry state: $key" }
    }
}
foreach ($path in $allowedInstallDirs) {
    if (Test-Path -LiteralPath $path) { throw "Refusing an existing CVR install directory: $path" }
}
$serviceData = Join-Path $env:ProgramData 'clash-verge-service'
if (Test-Path -LiteralPath $serviceData) { throw 'Refusing existing Clash Verge service core state.' }
if (Get-Service -Name 'clash_verge_service' -ErrorAction SilentlyContinue) { throw 'Refusing an existing Clash Verge service.' }

function Assert-NoCvrProcesses {
    foreach ($name in @('clash-verge', 'clash-verge-service', 'verge-mihomo', 'verge-mihomo-alpha')) {
        if (Get-Process -Name $name -ErrorAction SilentlyContinue) { throw "Unexpected CVR process is running: $name" }
    }
}
function Assert-NoService {
    if (Get-Service -Name 'clash_verge_service' -ErrorAction SilentlyContinue) { throw 'The installer smoke created or started the CVR service.' }
}
Assert-NoCvrProcesses

$webViewGuid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$webViewInstalled = $false
foreach ($key in @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$webViewGuid",
    "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$webViewGuid",
    "HKCU:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$webViewGuid"
)) {
    if (Test-Path -LiteralPath $key) {
        $pv = (Get-ItemProperty -LiteralPath $key -Name 'pv' -ErrorAction SilentlyContinue).pv
        if ($pv) { $webViewInstalled = $true; break }
    }
}
if (-not $webViewInstalled) { throw 'Refusing to let NSIS download or install WebView2 on the runner.' }
$vcRuntime = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64' -Name 'Installed' -ErrorAction SilentlyContinue
if ($null -eq $vcRuntime -or [int]$vcRuntime.Installed -ne 1) {
    throw 'Refusing to let NSIS download or install the Visual C++ runtime on the runner.'
}

if (-not $env:APPDATA -or -not $env:PR_SOURCE -or -not $env:CUSTOM_CORE) { throw 'Required runner paths are missing.' }
. (Join-Path $env:PR_SOURCE 'tools\network-lab\windows_core_preimage_paths.ps1')
. (Join-Path $PSScriptRoot 'windows_core_identity.ps1')
. (Join-Path $PSScriptRoot 'windows_native_waits.ps1')
$legacyStateTransactionScript = Join-Path $PSScriptRoot 'windows_legacy_state_transaction.ps1'
if (-not (Test-Path -LiteralPath $legacyStateTransactionScript -PathType Leaf)) { throw 'The shared legacy-state transaction helper is missing.' }
. $legacyStateTransactionScript
$idleBaselineGuardScript = Join-Path $PSScriptRoot 'windows_idle_baseline_guard.ps1'
if (-not (Test-Path -LiteralPath $idleBaselineGuardScript -PathType Leaf)) { throw 'The shared idle-baseline guard helper is missing.' }
. $idleBaselineGuardScript
$idleTransactionScript = Join-Path $PSScriptRoot 'windows_idle_transaction.ps1'
if (-not (Test-Path -LiteralPath $idleTransactionScript -PathType Leaf)) { throw 'The shared idle transaction helper is missing.' }
. $idleTransactionScript
$idleServiceStateScript = Join-Path $PSScriptRoot 'windows_idle_service_state.ps1'
if (-not (Test-Path -LiteralPath $idleServiceStateScript -PathType Leaf)) { throw 'The shared idle-service state helper is missing.' }
. $idleServiceStateScript
if (-not (Get-Command -Name Assert-CvrIdleServiceDesiredState -CommandType Function -ErrorAction SilentlyContinue)) { throw 'The idle-service state guard function is unavailable in installer scope.' }
if (-not (Get-Command -Name Assert-CvrIdleBaseline -CommandType Function -ErrorAction SilentlyContinue)) { throw 'The idle-baseline guard function is unavailable in installer scope.' }
$profileDirectory = Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev\profiles'
if (Test-Path -LiteralPath (Split-Path -Parent $profileDirectory)) { throw 'Refusing preexisting CVR app data.' }

$manifestPath = Join-Path $env:PR_SOURCE 'candidates\cvr-2.5.10\inputs.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$script:manifest = $manifest
if ($manifest.repository -ne 'clash-verge-rev/clash-verge-rev' -or (@($manifest.releases | ForEach-Object { $_.version }) -join ',') -ne '2.5.8,2.5.10') {
    throw 'Unexpected pinned CVR release pair.'
}
if (-not $env:STCVRC_BUILD_JSON -or -not (Test-Path -LiteralPath $env:STCVRC_BUILD_JSON -PathType Leaf)) { throw 'Fresh build identity report is missing.' }
$build = Get-Content -LiteralPath $env:STCVRC_BUILD_JSON -Raw | ConvertFrom-Json
$recipeSha = (& git -C $env:PR_SOURCE rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $build.schema_version -ne 1 -or $build.build_host -ne 'windows/amd64' -or $build.recipe_commit -ne $recipeSha) { throw 'Fresh build report does not belong to this Windows recipe.' }
$coreEntries = @($build.artifacts | Where-Object { $_.name -eq 'verge-mihomo.exe' -and $_.target -eq 'windows/amd64' })
if ($coreEntries.Count -ne 1 -or $coreEntries[0].sha256 -notmatch '^[0-9a-f]{64}$' -or [long]$coreEntries[0].size -lt 1) { throw 'Fresh Windows artifact identity is invalid.' }
$coreSha = [string]$coreEntries[0].sha256
# windowsNativeCandidate in inputs.json is the historical RC9 pin; validate the fresh RC11 build report here.
if ($build.version -cne '1.19.33-STCVRC-rc.11' -or
    $build.core_source_commit -cne 'a884ad53a3999dd35acab979e0bb040c47f6dbc9' -or
    $build.selected_dependency_versions.'github.com/gobwas/ws' -cne 'v1.5.0' -or
    $build.selected_dependency_versions.'github.com/insomniacslk/dhcp' -cne 'v0.0.0-20260719225207-c76316d4aa82') {
    throw 'Fresh Windows build is not the dependency-updated RC11 candidate.'
}
if (-not (Test-Path -LiteralPath $env:CUSTOM_CORE -PathType Leaf)) { throw 'Fresh STCVRC core is missing.' }
if ((Get-Item -LiteralPath $env:CUSTOM_CORE).Length -ne [long]$coreEntries[0].size) { throw 'Fresh Windows artifact size changed after build.' }
if ((Get-FileHash -LiteralPath $env:CUSTOM_CORE -Algorithm SHA256).Hash.ToLowerInvariant() -ne $coreSha) {
    throw 'Fresh STCVRC core bytes do not match the build report SHA256.'
}
Assert-StcvrcWindowsCoreVersionOutputVectors
$expectedCoreVersion = Get-StcvrcWindowsCoreVersionIdentity -Build $build
$coreVersionLines = @(& $env:CUSTOM_CORE -v 2>&1 | ForEach-Object { [string]$_ })
$coreExit = $LASTEXITCODE
if ($coreExit -ne 0 -or -not (Test-StcvrcWindowsCoreVersionOutput -VersionLines $coreVersionLines -ExpectedIdentity $expectedCoreVersion)) {
    throw "Fresh Windows core version mismatch. Expected [$expectedCoreVersion]; got [$($coreVersionLines -join "`n")]."
}

$installerPaths = @{
    '2.5.8' = $env:CVR_258_INSTALLER
    '2.5.10' = $env:CVR_2510_INSTALLER
}
foreach ($release in $manifest.releases) {
    $installer = $installerPaths[[string]$release.version]
    $asset = $release.assets.installer
    if (-not $installer -or -not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw "Missing pinned CVR $($release.version) installer." }
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() -ne $asset.sha256 -or
        (Get-Item -LiteralPath $installer).Length -ne [long]$asset.size) {
        throw "CVR $($release.version) installer changed after download verification."
    }
}


function Get-InstalledCvrDirectory {
    param([string]$ExpectedVersion)
    $records = @()
    foreach ($hive in @('HKLM:', 'HKCU:')) {
        $key = Join-Path $hive $uninstallRelative
        if (Test-Path -LiteralPath $key) {
            $records += Get-ItemProperty -LiteralPath $key
        }
    }
    if ($records.Count -ne 1 -or $records[0].DisplayName -ne 'Clash Verge') {
        throw "Expected one installed Clash Verge product record after $ExpectedVersion setup."
    }
    if ([string]$records[0].DisplayVersion -ne $ExpectedVersion) {
        throw "Expected CVR $ExpectedVersion; got $($records[0].DisplayVersion)."
    }
    $location = ([string]$records[0].InstallLocation).Trim([char]34)
    if (-not $location) { throw 'CVR installer did not register its install location.' }
    $fullPath = [IO.Path]::GetFullPath($location).TrimEnd([char]92)
    if ($allowedInstallDirs -notcontains $fullPath) { throw "Unexpected CVR install location: $fullPath" }
    $guiPath = Join-Path $fullPath 'clash-verge.exe'
    if (-not (Test-Path -LiteralPath $guiPath -PathType Leaf)) {
        throw 'Installed Clash Verge executable is missing.'
    }
    $expectedGuiSha = switch ($ExpectedVersion) {
        '2.5.8' { [string]$env:CVR_258_GUI_SHA256 }
        '2.5.10' { [string]$env:CVR_2510_GUI_SHA256 }
        default { throw "Unsupported CVR GUI pin version: $ExpectedVersion." }
    }
    if ($expectedGuiSha -notmatch '^[0-9a-f]{64}$') { throw "Invalid pinned CVR GUI SHA256 for $ExpectedVersion." }
    $expectedGuiSha = $expectedGuiSha.ToLowerInvariant()
    $installedGuiSha = (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($installedGuiSha -ne $expectedGuiSha) { throw "Installed CVR GUI SHA256 mismatch after $ExpectedVersion." }
    return $fullPath
}

function Invoke-CvrInstaller {
    param([string]$Version, [string[]]$Arguments, [switch]$PreserveCorePair)
    return Invoke-CvrStateTransaction -Phase "CVR $Version installer" -HelperVersion $Version -InstallDirectory $script:installDirectory -PreserveCorePair:$PreserveCorePair -Action {
        Invoke-CvrInstallerAction -Version $Version -Arguments $Arguments
    }
}

function Invoke-CvrInstallerAction {
    param([string]$Version, [string[]]$Arguments)
    $started = [DateTime]::UtcNow
    try {
        $installer = $installerPaths[$Version]
        $release = @($manifest.releases | Where-Object { [string]$_.version -ceq $Version })
        if ($release.Count -ne 1) { throw (New-CvrNativeProcessException -Role "installer-$Version" -Reason 'identity-mismatch' -TreeStopped $true -TimedOut $false) }
        $installerResult = Invoke-CvrNativeJobProcess -Role "installer-$Version" -FilePath $installer -ExpectedSha256 ([string]$release[0].assets.installer.sha256) -ArgumentList $Arguments -WorkingDirectory (Split-Path -Parent $installer) -OperationTimeoutMilliseconds 120000 -CleanupTimeoutMilliseconds 10000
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
    $release = @($script:manifest.releases | Where-Object { $_.version -ceq $Version })
    if ($release.Count -ne 1) { throw "Expected one pinned CVR $Version release." }
    $expected = [string]$release[0].serviceInstallHelperSha256
    if ($expected -notmatch '^[0-9a-f]{64}$') { throw "CVR $Version helper pin is missing or malformed." }
    $suffix = if ($Version -eq '2.5.8') { '258' } else { '2510' }
    $path = [Environment]::GetEnvironmentVariable("CVR_$($suffix)_SERVICE_INSTALL_HELPER_PATH")
    $envSha = [Environment]::GetEnvironmentVariable("CVR_$($suffix)_SERVICE_INSTALL_HELPER_SHA256")
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "The extracted CVR $Version service-install helper is missing."
    }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $expected -or $envSha -cne $expected) {
        throw "Extracted CVR $Version helper does not match its installer-derived pin."
    }
    return [PSCustomObject]@{ path=$path; sha256=$expected }
}

function Get-CvrCorePairPreimage {
    param([string]$InstallDirectory)
    Assert-NoService
    Assert-NoCvrProcesses
    $targets = @(
        [PSCustomObject]@{ role='Program Files core'; backupLabel='program-files'; path=(Join-Path $InstallDirectory 'verge-mihomo.exe') },
        [PSCustomObject]@{ role='service core'; backupLabel='service'; path=(Join-Path $serviceData 'cores\verge-mihomo.exe') }
    )
    if ([IO.Path]::GetFullPath($targets[0].path) -ieq [IO.Path]::GetFullPath($targets[1].path)) {
        throw 'Program Files and service core paths are not separate.'
    }
    $records = foreach ($target in $targets) {
        if (-not (Test-Path -LiteralPath $target.path -PathType Leaf)) { throw "Missing $($target.role) before NSIS." }
        $path = [IO.Path]::GetFullPath($target.path)
        $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $acl = Get-Acl -LiteralPath $path
        $backup = Save-CvrCorePreimageBackup -Root $env:RUNNER_TEMP -Label $target.backupLabel -SourcePath $path -ExpectedSha256 $sha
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
    Assert-NoService
    Assert-NoCvrProcesses

    # Validate both backups before the first live core write.
    $null = Get-CvrCorePreimageBackupBytes -Entry $Preimage.programFiles -Role 'Program Files'
    $null = Get-CvrCorePreimageBackupBytes -Entry $Preimage.service -Role 'service'

    $failures = [Collections.Generic.List[string]]::new()
    try {
        Restore-CvrCoreFilePreimage -Entry $Preimage.programFiles -Role 'Program Files'
    } catch {
        $failures.Add([string]$_.Exception.Message)
    }
    $serviceRestoreStage = 'helper lookup'
    $serviceRestoreDiagnostic = ''
    try {
        $entry = $Preimage.service
        $serviceRestoreStage = 'service core preimage backup verification'
        $null = Get-CvrCorePreimageBackupBytes -Entry $entry -Role 'service'
        $serviceRestoreStage = 'helper lookup'
        $helper = Get-CvrServiceInstallHelper -Version $HelperVersion
        $serviceRestoreStage = 'helper core restore'
        $null = Invoke-CvrPinnedNativeHelper -Version $HelperVersion -FilePath $helper.path -ExpectedSha256 $helper.sha256 -ArgumentList @('--install-core',[string]$entry.backup,'--sha256',[string]$entry.sha256) -OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000
        $serviceRestoreStage = 'service core content verification'
        if (-not (Test-Path -LiteralPath $entry.path -PathType Leaf)) {
            $serviceRestoreDiagnostic = 'service core destination missing after helper'
            throw 'service core destination missing'
        }
        $restoredHash = (Get-FileHash -LiteralPath $entry.path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($restoredHash -cne $entry.sha256) {
            $serviceRestoreDiagnostic = "content SHA256 expected=$($entry.sha256) actual=$restoredHash"
            throw 'service core hash mismatch'
        }
        $serviceRestoreStage = 'service core ACL restore'
        if ((Get-Acl -LiteralPath $entry.path).Sddl -cne $entry.sddl) {
            Set-Acl -LiteralPath $entry.path -AclObject $entry.acl
        }
        $serviceRestoreStage = 'service core ACL verification'
        $restoredSddl = (Get-Acl -LiteralPath $entry.path).Sddl
        if ($restoredSddl -cne $entry.sddl) {
            $expectedAclHash = Get-CvrStringSha256 -Value $entry.sddl
            $actualAclHash = Get-CvrStringSha256 -Value $restoredSddl
            $serviceRestoreDiagnostic = "ACL SDDL SHA256 expected=$expectedAclHash actual=$actualAclHash"
            throw 'service core ACL mismatch'
        }
    } catch {
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) { throw $_.Exception }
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
    Assert-CvrCorePairPreimage -Preimage $Preimage -Phase 'rollback'
}

function Save-CvrSyntheticStockCore {
    param([string]$InstallDirectory)
    $path = [IO.Path]::GetFullPath((Join-Path $InstallDirectory 'verge-mihomo.exe'))
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Pinned 2.5.8 stock Program Files core is missing.' }
    $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sha -ceq $coreSha) { throw 'Synthetic stock Program Files core must differ from the candidate service core.' }
    $acl = Get-Acl -LiteralPath $path
    $backup = Save-CvrCorePreimageBackup -Root $env:RUNNER_TEMP -Label '258-stock' -SourcePath $path -ExpectedSha256 $sha
    return [PSCustomObject]@{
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

function Set-CvrSyntheticSplitCorePreimage {
    param([string]$InstallDirectory, $StockCore)
    if (-not $StockCore) { throw 'The retained 2.5.8 stock core preimage is missing.' }
    $stockBytes = Get-CvrCorePreimageBackupBytes -Entry $StockCore -Role '2.5.8 stock'
    $programFilesCore = Join-Path $InstallDirectory 'verge-mihomo.exe'
    if ([IO.Path]::GetFullPath([string]$StockCore.path) -ine [IO.Path]::GetFullPath($programFilesCore)) {
        throw 'Signed stock Program Files core path pin changed.'
    }
    $serviceCore = Join-Path $serviceData 'cores\verge-mihomo.exe'
    if (-not (Test-Path -LiteralPath $serviceCore -PathType Leaf) -or
        (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant() -cne $coreSha) {
        throw 'Synthetic service core is not the pinned candidate preimage.'
    }
    [IO.File]::WriteAllBytes($programFilesCore, [byte[]]$stockBytes)
    Set-Acl -LiteralPath $programFilesCore -AclObject $StockCore.acl
    if ((Get-FileHash -LiteralPath $programFilesCore -Algorithm SHA256).Hash.ToLowerInvariant() -cne $StockCore.sha256 -or
        (Get-Acl -LiteralPath $programFilesCore).Sddl -cne $StockCore.sddl) {
        throw 'Could not establish the separate signed-stock Program Files core preimage.'
    }
    if ($StockCore.sha256 -ceq $coreSha) { throw 'Synthetic Program Files and service core preimages are not distinct.' }
}

function Invoke-CvrOverlayReinstall {
    param([string]$InstallDirectory)
    return Invoke-CvrStateTransaction -Phase 'CVR 2.5.10 overlay' -HelperVersion '2.5.10' -InstallDirectory $InstallDirectory -PreserveCorePair -Action {
        Invoke-CvrOverlayReinstallAction -InstallDirectory $InstallDirectory
    }
}

function Invoke-CvrOverlayReinstallAction {
    param([string]$InstallDirectory)
    $started = [DateTime]::UtcNow
    $guiPath = Join-Path $InstallDirectory 'clash-verge.exe'
    $gui = $null
    $guiNative = $null
    $installerNative = $null
    $installerWatch = $null
    $overlayInterval = $null
    $treeCleanupFailure = $null
    $otherCleanupFailure = $null
    $overlayDiagnosticStage = 'setup'
    try {
        if (-not (Test-Path -LiteralPath $guiPath -PathType Leaf)) { throw 'Pinned CVR 2.5.10 GUI is missing before overlay.' }
        $expectedGuiSha = ([string]$env:CVR_2510_GUI_SHA256).ToLowerInvariant()
        $actualGuiSha = (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($expectedGuiSha.Length -ne 64 -or $expectedGuiSha -notmatch '^[0-9a-f]+$' -or $actualGuiSha -ne $expectedGuiSha) {
            throw 'Pinned CVR 2.5.10 GUI SHA256 mismatch before overlay.'
        }

        $overlayInterval = [PSCustomObject]@{ phase='overlay'; startUtc=$started; endUtc=[DateTime]::MaxValue }
        $script:overlayIntervals.Add($overlayInterval)
        $installerWatch = [Diagnostics.Stopwatch]::StartNew()
        $guiNative = Start-CvrNativeJobProcess -Role 'gui-2.5.10' -FilePath $guiPath -ExpectedSha256 $expectedGuiSha -ArgumentList @() -WorkingDirectory (Get-Location).ProviderPath -DeadlineWatch $installerWatch -DeadlineMilliseconds 120000 -CleanupTimeoutMilliseconds 10000 -VisibleWindow
        $gui = [Diagnostics.Process]::GetProcessById([int]$guiNative.Job.RootProcessId)
        if (-not (Get-Process -Id $gui.Id -ErrorAction SilentlyContinue)) { throw 'Pinned CVR GUI process exited before overlay started.' }
        $guiRecord = Get-CimInstance Win32_Process -Filter "ProcessId = $($gui.Id)" -OperationTimeoutSec 5 -ErrorAction Stop
        if (-not $guiRecord -or -not $guiRecord.ExecutablePath) { throw 'Could not verify the running CVR GUI executable path.' }
        $actualGuiPath = [IO.Path]::GetFullPath([string]$guiRecord.ExecutablePath).TrimEnd([char]92)
        $expectedGuiPath = [IO.Path]::GetFullPath($guiPath).TrimEnd([char]92)
        if ($actualGuiPath -ine $expectedGuiPath) { throw "Running GUI process did not match the pinned install path: $actualGuiPath" }

        $installerPath = [IO.Path]::GetFullPath([string]$installerPaths['2.5.10'])
        $release = @($manifest.releases | Where-Object { [string]$_.version -ceq '2.5.10' })
        if ($release.Count -ne 1) { throw (New-CvrNativeProcessException -Role 'installer-2.5.10' -Reason 'identity-mismatch' -TreeStopped $true -TimedOut $false) }
        $installerNative = Start-CvrNativeJobProcess -Role 'installer-2.5.10' -FilePath $installerPath -ExpectedSha256 ([string]$release[0].assets.installer.sha256) -ArgumentList @('/S','/P','/UPDATE','/NS') -WorkingDirectory (Split-Path -Parent $installerPath) -DeadlineWatch $installerWatch -DeadlineMilliseconds 120000 -CleanupTimeoutMilliseconds 10000
        $guiExitedDuringOverlay = $false
        $nativeSnapshot = $null
        while ($installerWatch.ElapsedMilliseconds -lt 120000) {
            $overlayDiagnosticStage = 'snapshot'
            $nativeSnapshot = Get-CvrNativeJobProcessSnapshot -NativeProcess $installerNative
            $overlayDiagnosticStage = 'exit-time-compare'
            if ($guiNative.Job.RootHasExited -and $nativeSnapshot.RootExited -and
                $guiNative.Job.RootExitUtc -ne [DateTime]::MinValue -and $nativeSnapshot.RootExitUtc -ne [DateTime]::MinValue) {
                $guiExitTime = ([DateTime]$guiNative.Job.RootExitUtc).ToUniversalTime()
                if ($guiExitTime -ge $installerNative.Job.StartedUtc.ToUniversalTime() -and $guiExitTime -lt $nativeSnapshot.RootExitUtc.ToUniversalTime()) {
                    $guiExitedDuringOverlay = $true
                }
            }
            if ($nativeSnapshot.TreeStopped) { break }
            $remainingMilliseconds = 120000 - [int]$installerWatch.ElapsedMilliseconds
            if ($remainingMilliseconds -le 0) { break }
            Start-Sleep -Milliseconds ([Math]::Max(1,[Math]::Min(50,$remainingMilliseconds)))
        }
        $overlayDiagnosticStage = 'installer-complete'
        $installerResult = Complete-CvrNativeJobProcess -NativeProcess $installerNative -OperationTimeoutMilliseconds 120000
        $overlayDiagnosticStage = 'exit-time-compare'
        if ($guiNative.Job.RootHasExited -and $installerResult.RootExited -and
            $guiNative.Job.RootExitUtc -ne [DateTime]::MinValue -and $installerResult.RootExitUtc -ne [DateTime]::MinValue) {
            $guiExitTime = ([DateTime]$guiNative.Job.RootExitUtc).ToUniversalTime()
            if ($guiExitTime -ge $installerNative.Job.StartedUtc.ToUniversalTime() -and $guiExitTime -lt $installerResult.RootExitUtc.ToUniversalTime()) {
                $guiExitedDuringOverlay = $true
            }
        }
        if (-not $guiExitedDuringOverlay) { throw 'Expected the pinned CVR GUI process to exit during overlay.' }

        $guiClosure = Stop-CvrNativeProcessTree -NativeProcess $guiNative -GraceWaitMilliseconds 5000
        if (-not $guiClosure.confirmed) {
            if ($guiClosure.exception -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$guiClosure.exception.TreeStopped) { throw $guiClosure.exception }
            throw (New-CvrNativeProcessException -Role 'gui-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false)
        }
        $verifiedDirectory = Get-InstalledCvrDirectory -ExpectedVersion '2.5.10'
        if ($verifiedDirectory -ne $InstallDirectory) { throw 'CVR 2.5.10 overlay changed the install directory.' }
        Assert-NoService
        Assert-NoCvrProcesses
        Write-Host 'CVR 2.5.10 overlay completed while the pinned GUI process was running; app exited during overlay and both owned process trees were closed.'
    } catch {
        $overlayFailureRecord = $_
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $overlayFailureRecord) {
            $script:nativeProcessTreeClosureUnconfirmed = $true
            if (-not $script:nativeProcessTreeClosureFailure) { $script:nativeProcessTreeClosureFailure = $_.Exception }
            throw $_.Exception
        }
        try {
            $safeOverlayStage=if([string]$overlayDiagnosticStage -in @('snapshot','gui-refresh','exit-time-compare','installer-complete')){[string]$overlayDiagnosticStage}else{'unknown'}
            $safeOverlayType='unknown';try{$candidateOverlayType=[string]$overlayFailureRecord.Exception.GetType().Name;if($candidateOverlayType -match '^[A-Za-z][A-Za-z0-9]{0,63}$'){$safeOverlayType=$candidateOverlayType}}catch{}
            $safeOverlayLine=0;$safeOverlayScript='other'
            try{$overlayInfo=$overlayFailureRecord.InvocationInfo;$candidateOverlayLine=[int]$overlayInfo.ScriptLineNumber;if($candidateOverlayLine -ge 1 -and $candidateOverlayLine -le 10000){$safeOverlayLine=$candidateOverlayLine};if([IO.Path]::GetFileName([string]$overlayInfo.ScriptName) -ceq 'windows_install_update.ps1'){$safeOverlayScript='windows_install_update.ps1'}}catch{}
            Write-Host ("STCVRC_DIAG overlay-first-failure stage={0} type={1} line={2} script={3}" -f $safeOverlayStage,$safeOverlayType,$safeOverlayLine,$safeOverlayScript)
        } catch {}
        throw
    } finally {
        try {
            if ($installerNative) {
                try {
                    if (-not $installerNative.Completed) {
                        $cleanup = Stop-CvrNativeJobProcess -NativeProcess $installerNative
                        if (-not $cleanup.TreeStopped) {
                            throw (New-CvrNativeProcessException -Role 'installer-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $true -ElapsedMilliseconds $installerWatch.ElapsedMilliseconds)
                        }
                    }
                } catch {
                    if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) {
                        if (-not $treeCleanupFailure) { $treeCleanupFailure = $_.Exception }
                    } elseif (-not $otherCleanupFailure) { $otherCleanupFailure = $_.Exception }
                } finally {
                    try { Close-CvrNativeJobProcess -NativeProcess $installerNative }
                    catch { if (-not $otherCleanupFailure) { $otherCleanupFailure = $_.Exception } }
                }
            }
            if ($guiNative) {
                try {
                    if (-not $guiNative.Closed) {
                        $guiCleanup = Stop-CvrNativeProcessTree -NativeProcess $guiNative -GraceWaitMilliseconds 5000
                        if (-not [bool]$guiCleanup.confirmed) {
                            if ($guiCleanup.exception -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$guiCleanup.exception.TreeStopped) {
                                if (-not $treeCleanupFailure) { $treeCleanupFailure = $guiCleanup.exception }
                            } elseif (-not $treeCleanupFailure) {
                                $treeCleanupFailure = New-CvrNativeProcessException -Role 'gui-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
                            }
                        }
                    }
                } catch {
                    if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) {
                        if (-not $treeCleanupFailure) { $treeCleanupFailure = $_.Exception }
                    } elseif (-not $otherCleanupFailure) { $otherCleanupFailure = $_.Exception }
                } finally {
                    if (-not $guiNative.Closed) {
                        try { Close-CvrNativeJobProcess -NativeProcess $guiNative }
                        catch { if (-not $otherCleanupFailure) { $otherCleanupFailure = $_.Exception } }
                    }
                }
            }
        } finally {
            if ($gui) { try { $gui.Dispose() } catch { if (-not $otherCleanupFailure) { $otherCleanupFailure = $_.Exception } } }
            if ($installerWatch) { $installerWatch.Stop() }
            if ($overlayInterval) { $overlayInterval.endUtc = [DateTime]::UtcNow }
            $script:phaseBoundaries.Add([PSCustomObject]@{ phase='overlay-reinstall'; startUtc=$started; endUtc=[DateTime]::UtcNow })
        }
        if ($treeCleanupFailure) {
            $script:nativeProcessTreeClosureUnconfirmed = $true
            if (-not $script:nativeProcessTreeClosureFailure) { $script:nativeProcessTreeClosureFailure = $treeCleanupFailure }
        }
        if ($script:nativeProcessTreeClosureUnconfirmed) {
            if ($script:nativeProcessTreeClosureFailure -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$script:nativeProcessTreeClosureFailure.TreeStopped) {
                throw $script:nativeProcessTreeClosureFailure
            }
            throw (New-CvrNativeProcessException -Role 'gui-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false)
        }
        if ($otherCleanupFailure) { throw $otherCleanupFailure }
    }
}
function Install-CandidateCore {
    param([string]$InstallDirectory, [string]$Phase, [ValidateSet('2.5.8','2.5.10')][string]$HelperVersion)
    $started = [DateTime]::UtcNow
    try {
        $installedCore = Join-Path $InstallDirectory 'verge-mihomo.exe'
        if (-not (Test-Path -LiteralPath $installedCore -PathType Leaf)) { throw "CVR $Phase core path is missing." }
        Copy-Item -LiteralPath $env:CUSTOM_CORE -Destination $installedCore -Force
        if ((Get-FileHash -LiteralPath $installedCore -Algorithm SHA256).Hash.ToLowerInvariant() -ne $coreSha) {
            throw "Fresh candidate core was not restored after $Phase."
        }
        $helpers = @(Get-ChildItem -LiteralPath $InstallDirectory -Recurse -File -Filter 'clash-verge-service-install.exe')
        if ($helpers.Count -ne 1) { throw "Expected one service core-staging helper after $Phase; found $($helpers.Count)." }
        $helperPin = Get-CvrServiceInstallHelper -Version $HelperVersion
        if ((Get-FileHash -LiteralPath $helpers[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $helperPin.sha256) {
            throw "Installed CVR $HelperVersion service helper does not match its extracted installer pin."
        }
        $null = Invoke-CvrPinnedNativeHelper -Version $HelperVersion -FilePath $helpers[0].FullName -ExpectedSha256 $helperPin.sha256 -ArgumentList @('--install-core',$installedCore,'--sha256',$coreSha) -OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000
        $stagedCore = Join-Path $serviceData 'cores\verge-mihomo.exe'
        if (-not (Test-Path -LiteralPath $stagedCore -PathType Leaf) -or
            (Get-FileHash -LiteralPath $stagedCore -Algorithm SHA256).Hash.ToLowerInvariant() -ne $coreSha) {
            throw "Service helper did not stage the fresh candidate core after $Phase."
        }
    } finally {
        $script:phaseBoundaries.Add([PSCustomObject]@{ phase="stage-core-$Phase"; startUtc=$started; endUtc=[DateTime]::UtcNow })
    }
}

$script:nativeProcessTreeClosureUnconfirmed = $false
$script:nativeProcessTreeClosureFailure = $null
$script:nativeIntervals = [Collections.Generic.List[object]]::new()
$script:overlayIntervals = [Collections.Generic.List[object]]::new()
$script:phaseBoundaries = [Collections.Generic.List[object]]::new()
$script:nativeFailures = [Collections.Generic.List[string]]::new()
$nativeScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_native_acceptance.ps1'
$portPlanScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_native_port_plan.ps1'
if (-not (Test-Path -LiteralPath $portPlanScript -PathType Leaf) -or -not $env:RUNNER_TEMP) { throw 'Native phase DNS port-plan inputs are missing.' }
. $portPlanScript
$env:STCVRC_NATIVE_PORT_PLAN = Join-Path $env:RUNNER_TEMP 'stcvrc-native-port-plan.json'
if (Test-Path -LiteralPath $env:STCVRC_NATIVE_PORT_PLAN) { throw 'Refusing a preexisting native DNS port plan on the disposable runner.' }
$null = Get-StcvrcNativePortPlan -Path $env:STCVRC_NATIVE_PORT_PLAN
Write-Host 'Created one validated DNS port plan for seed, update, and recovery phases.'
function Get-CvrIdleBaselineObservation {
    param(
        [ValidateSet('2.5.8','2.5.10')][string]$Version,
        [string]$InstallDirectory,
        [object]$CoreShouldBeRunning,
        [string]$ExpectedProgramFilesCoreSha256,
        [string]$ExpectedServiceCoreSha256
    )
    $expectedGuiSha = if ($Version -eq '2.5.8') { [string]$env:CVR_258_GUI_SHA256 } else { [string]$env:CVR_2510_GUI_SHA256 }
    $expectedServiceExeSha = if ($Version -eq '2.5.8') { [string]$env:CVR_258_SERVICE_SHA256 } else { [string]$env:CVR_2510_SERVICE_SHA256 }
    if ($expectedGuiSha -notmatch '^[0-9a-f]{64}$' -or $expectedServiceExeSha -notmatch '^[0-9a-f]{64}$') {
        throw 'Idle baseline GUI or service executable pin is malformed.'
    }

    $guiPath = [IO.Path]::GetFullPath((Join-Path $InstallDirectory 'clash-verge.exe'))
    $programFilesCore = [IO.Path]::GetFullPath((Join-Path $InstallDirectory 'verge-mihomo.exe'))
    $serviceCore = [IO.Path]::GetFullPath((Join-Path $serviceData 'cores\verge-mihomo.exe'))
    $serviceExe = [IO.Path]::GetFullPath((Join-Path $serviceData 'bin\clash-verge-service.exe'))
    if (-not (Test-Path -LiteralPath $guiPath -PathType Leaf) -or
        (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedGuiSha.ToLowerInvariant()) {
        throw 'Idle baseline GUI SHA256 mismatch.'
    }
    if (-not (Test-Path -LiteralPath $programFilesCore -PathType Leaf) -or
        -not (Test-Path -LiteralPath $serviceCore -PathType Leaf)) {
        throw 'Idle baseline core path is missing.'
    }

    $serviceRecord = Get-CimInstance Win32_Service -Filter "Name='clash_verge_service'" -ErrorAction Stop
    $serviceStatus = if ($serviceRecord) { [string]$serviceRecord.State } else { 'Missing' }
    $servicePid = if ($serviceRecord) { [int]$serviceRecord.ProcessId } else { 0 }
    if ($serviceRecord -and ($serviceStatus -cne 'Running' -or $servicePid -le 0)) {
        throw 'Idle baseline service process identity is unavailable.'
    }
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
            if (-not $serviceRecord -or [int]$process.ProcessId -ne $servicePid -or $processPath -ine $serviceExe) {
                throw 'Idle baseline found an unowned service process.'
            }
        } elseif ($process.Name -ieq 'verge-mihomo.exe' -or $process.Name -ieq 'verge-mihomo-alpha.exe') {
            $processDirectory = [IO.Path]::GetDirectoryName($processPath)
            if ($processDirectory -ine $programFilesCoreDirectory -and $processDirectory -ine $serviceCoreDirectory) {
                throw 'Idle baseline found an unowned core process.'
            }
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
    $expectedOwnerSid = [string]$identity.User.Value
    $null = Invoke-CvrIdleServiceActionWithStateGuard -ServiceDataRoot $serviceData -ExpectedOwnerSid $expectedOwnerSid -Action {
        $null = Invoke-CvrPinnedNativeHelper -Version $Version -FilePath $helper.path -ExpectedSha256 $helper.sha256 -ArgumentList @('--install-service','--install-core',[string]$CoreEntry.backup,'--sha256',[string]$CoreEntry.sha256) -OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000
    }

    $serviceCore = Join-Path $serviceData 'cores\verge-mihomo.exe'
    if (-not (Test-Path -LiteralPath $serviceCore -PathType Leaf) -or
        (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$CoreEntry.sha256) {
        throw 'Pinned helper did not publish the idle service core bytes.'
    }
    if ((Get-Acl -LiteralPath $serviceCore).Sddl -cne [string]$CoreEntry.sddl) {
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

function Get-CvrRunnerStopSnapshot {
    param(
        [Parameter(Mandatory)][Diagnostics.Stopwatch]$Watch,
        [Parameter(Mandatory)][ValidateRange(1,60000)][int]$AbsoluteDeadlineMilliseconds
    )
    $remaining = $AbsoluteDeadlineMilliseconds - [int]$Watch.ElapsedMilliseconds
    if ($remaining -lt 1000) { throw 'runner-stop-read-budget-expired' }
    $timeoutSeconds = [int][Math]::Floor($remaining / 1000)
    $services = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='clash_verge_service'" -OperationTimeoutSec $timeoutSeconds -ErrorAction Stop)
    if ($Watch.ElapsedMilliseconds -ge $AbsoluteDeadlineMilliseconds) { throw 'runner-stop-read-budget-expired' }
    $remaining = $AbsoluteDeadlineMilliseconds - [int]$Watch.ElapsedMilliseconds
    if ($remaining -lt 1000) { throw 'runner-stop-read-budget-expired' }
    $timeoutSeconds = [int][Math]::Floor($remaining / 1000)
    $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='clash-verge.exe' OR Name='clash-verge-service.exe' OR Name='verge-mihomo.exe' OR Name='verge-mihomo-alpha.exe'" -OperationTimeoutSec $timeoutSeconds -ErrorAction Stop)
    if ($Watch.ElapsedMilliseconds -ge $AbsoluteDeadlineMilliseconds) { throw 'runner-stop-read-budget-expired' }
    return [PSCustomObject]@{ Services=$services; Processes=$processes }
}

function New-CvrRunnerStopUnconfirmed {
    param([switch]$TimedOut, [long]$ElapsedMilliseconds = 0)
    if ($TimedOut) { $script:nativeWaitTimedOut = $true }
    return New-CvrNativeProcessException -Role 'sc-stop' -Reason 'runner-stop-unconfirmed' -TreeStopped $false -TimedOut ([bool]$TimedOut) -ElapsedMilliseconds $ElapsedMilliseconds
}

function Stop-CvrRunnerRuntime {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $operationBudgetMilliseconds = 30000
    $proofDeadlineMilliseconds = 40000
    $serviceDataRoot = [IO.Path]::GetFullPath($serviceData).TrimEnd([char]92)
    $expectedServiceExe = [IO.Path]::GetFullPath((Join-Path $serviceDataRoot 'bin\clash-verge-service.exe'))
    $scExe = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\sc.exe'))
    $system32 = [IO.Path]::GetDirectoryName($scExe)
    $servicePins = @([string]$env:CVR_258_SERVICE_SHA256,[string]$env:CVR_2510_SERVICE_SHA256) | Where-Object { $_ -match '^[0-9a-f]{64}$' }
    $guiPins = @([string]$env:CVR_258_GUI_SHA256,[string]$env:CVR_2510_GUI_SHA256) | Where-Object { $_ -match '^[0-9a-f]{64}$' }
    $corePins = [Collections.Generic.List[string]]::new()
    foreach ($pin in @([string]$coreSha,[string]$script:stockProgramFilesCore.sha256,[string]$script:idleCorePair.programFiles.sha256,[string]$script:idleCorePair.service.sha256)) {
        if ($pin -match '^[0-9a-f]{64}$' -and -not $corePins.Contains($pin.ToLowerInvariant())) { $corePins.Add($pin.ToLowerInvariant()) }
    }
    $corePaths = [Collections.Generic.List[string]]::new()
    foreach ($directory in $allowedInstallDirs) {
        foreach ($leaf in @('verge-mihomo.exe','verge-mihomo-alpha.exe')) {
            $candidatePath = [IO.Path]::GetFullPath((Join-Path $directory $leaf))
            if (@($corePaths | Where-Object { $_ -ieq $candidatePath }).Count -eq 0) { $corePaths.Add($candidatePath) }
        }
    }
    foreach ($leaf in @('verge-mihomo.exe','verge-mihomo-alpha.exe')) {
        $candidatePath = [IO.Path]::GetFullPath((Join-Path (Join-Path $serviceDataRoot 'cores') $leaf))
        if (@($corePaths | Where-Object { $_ -ieq $candidatePath }).Count -eq 0) { $corePaths.Add($candidatePath) }
    }
    $knownServicePid = 0
    $serviceStopIssued = $false
    $serviceDeleteIssued = $false
    $terminationRequests = @{}
    $timedOut = $false
    $diagnosticStage = 'cim-read'
    try {
        while ($watch.ElapsedMilliseconds -lt $proofDeadlineMilliseconds) {
            $diagnosticStage = 'cim-read'
            $snapshot = Get-CvrRunnerStopSnapshot -Watch $watch -AbsoluteDeadlineMilliseconds $proofDeadlineMilliseconds
            $diagnosticStage = 'service-identity'
            if ($snapshot.Services.Count -gt 1) { throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds) }
            $service = if ($snapshot.Services.Count -eq 1) { $snapshot.Services[0] } else { $null }
            if ($service) {
                if ([string]$service.Name -cne 'clash_verge_service') {
                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                }
                $pathText = [string]$service.PathName
                $pathMatch = [regex]::Match($pathText,'^\s*(?:"([^"]+)"|(\S+))')
                if (-not $pathMatch.Success) {
                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                }
                $registeredPath = if ($pathMatch.Groups[1].Success) { [string]$pathMatch.Groups[1].Value } else { [string]$pathMatch.Groups[2].Value }
                if ([IO.Path]::GetFullPath($registeredPath) -ine $expectedServiceExe -or
                    -not (Test-Path -LiteralPath $expectedServiceExe -PathType Leaf)) {
                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                }
                $registeredSha = (Get-FileHash -LiteralPath $expectedServiceExe -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                if ($servicePins -notcontains $registeredSha) {
                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                }
                $servicePid = [int]$service.ProcessId
                if ($servicePid -gt 0) { $knownServicePid = $servicePid }
                if ([string]$service.State -notin @('Running','Stopped','Start Pending','Stop Pending','Paused','Continue Pending','Pause Pending')) {
                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                }
            }
            $diagnosticStage = 'process-identity'
            $serviceProcesses = @($snapshot.Processes | Where-Object { [string]$_.Name -ieq 'clash-verge-service.exe' })
            if ($serviceProcesses.Count -gt 1) { throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds) }
            $rows = [Collections.Generic.List[object]]::new()
            foreach ($process in $snapshot.Processes) {
                if (-not $process.ExecutablePath -or [int]$process.ProcessId -le 0 -or -not $process.CreationDate) {
                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                }
                $path = [IO.Path]::GetFullPath([string]$process.ExecutablePath)
                $name = [string]$process.Name
                $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                $kind = ''
                if ($name -ieq 'clash-verge-service.exe') {
                    if ($path -ine $expectedServiceExe -or $servicePins -notcontains $sha) {
                        throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                    }
                    if ($service) {
                        if ([int]$service.ProcessId -gt 0 -and [int]$process.ProcessId -ne [int]$service.ProcessId) {
                            throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                        }
                    } elseif ($knownServicePid -le 0 -or [int]$process.ProcessId -ne $knownServicePid) {
                        throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                    }
                    $kind = 'service'
                } elseif ($name -ieq 'clash-verge.exe') {
                    $allowedGuiPath = $false
                    foreach ($directory in $allowedInstallDirs) {
                        if ($path -ieq [IO.Path]::GetFullPath((Join-Path $directory 'clash-verge.exe'))) { $allowedGuiPath = $true }
                    }
                    if (-not $allowedGuiPath -or $guiPins -notcontains $sha) {
                        throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                    }
                    $kind = 'gui'
                } elseif ($name -ieq 'verge-mihomo.exe' -or $name -ieq 'verge-mihomo-alpha.exe') {
                    if (@($corePaths | Where-Object { $_ -ieq $path }).Count -eq 0 -or $corePins -notcontains $sha) {
                        throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                    }
                    $kind = 'core'
                } else {
                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                }
                $diagnosticStage = 'creation-time'
                $createdFileTime = ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $process.CreationDate
                if ($createdFileTime -le 0) { throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds) }
                $rows.Add([PSCustomObject]@{ ProcessId=[int]$process.ProcessId; CreatedFileTime=[long]$createdFileTime; Path=$path; Kind=$kind })
            }
            $serviceProcessPresent = ($serviceProcesses.Count -eq 1)
            if (-not $service -and -not $rows.Count) {
                Write-Host "STCVRC_RUNNER_STOP state=closed timedOut=$($timedOut.ToString().ToLowerInvariant()) operationMs=$([Math]::Min($watch.ElapsedMilliseconds,$operationBudgetMilliseconds)) proofMs=$($watch.ElapsedMilliseconds) result=PASS"
                return
            }
            $canMutate = ($watch.ElapsedMilliseconds -lt $operationBudgetMilliseconds)
            if ($canMutate) {
                if ($service -and [string]$service.State -cne 'Stopped' -and -not $serviceStopIssued) {
                    if ([int]$service.ProcessId -le 0) { throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds) }
                    $serviceStopIssued = $true
                    $remainingOperation = $operationBudgetMilliseconds - [int]$watch.ElapsedMilliseconds
                    if ($remainingOperation -le 0) { $timedOut = $true; $script:nativeWaitTimedOut = $true }
                    else {
                        try {
                            $diagnosticStage = 'service-stop'
                            $null = Invoke-CvrNativeJobProcess -Role 'sc-stop' -FilePath $scExe -ArgumentList @('stop','clash_verge_service') -WorkingDirectory $system32 -OperationTimeoutMilliseconds $remainingOperation -CleanupTimeoutMilliseconds 10000 -DeadlineWatch $watch -DeadlineMilliseconds $operationBudgetMilliseconds
                        } catch {
                            if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) { throw $_.Exception }
                            if ($_.Exception -isnot [Stcvrc.CvrNativeProcessException] -or -not [bool]$_.Exception.TreeStopped) { throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds) }
                            if ([bool]$_.Exception.TimedOut) { $timedOut = $true; $script:nativeWaitTimedOut = $true }
                        }
                    }
                } elseif ($service -and [string]$service.State -ceq 'Stopped' -and -not $serviceProcessPresent -and -not $serviceDeleteIssued) {
                    $remainingOperation = $operationBudgetMilliseconds - [int]$watch.ElapsedMilliseconds
                    if ($remainingOperation -le 0) { $timedOut = $true; $script:nativeWaitTimedOut = $true }
                    else {
                        $serviceDeleteIssued = $true
                        try {
                            $diagnosticStage = 'service-delete'
                            $null = Invoke-CvrNativeJobProcess -Role 'sc-delete' -FilePath $scExe -ArgumentList @('delete','clash_verge_service') -WorkingDirectory $system32 -OperationTimeoutMilliseconds $remainingOperation -CleanupTimeoutMilliseconds 10000 -DeadlineWatch $watch -DeadlineMilliseconds $operationBudgetMilliseconds
                        } catch {
                            if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) { throw $_.Exception }
                            if ($_.Exception -isnot [Stcvrc.CvrNativeProcessException] -or -not [bool]$_.Exception.TreeStopped) { throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds) }
                            if ([bool]$_.Exception.TimedOut) { $timedOut = $true; $script:nativeWaitTimedOut = $true }
                        }
                    }
                }
                if ($watch.ElapsedMilliseconds -lt $operationBudgetMilliseconds) {
                    $serviceStopped = (-not $service -or [string]$service.State -ceq 'Stopped')
                    if ($serviceStopped -and $serviceProcessPresent) {
                        $row = $rows | Where-Object { $_.Kind -eq 'service' -and $_.ProcessId -eq $knownServicePid } | Select-Object -First 1
                        if (-not $row) { throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds) }
                        $key = "$($row.ProcessId)|$($row.CreatedFileTime)"
                        if (-not $terminationRequests.ContainsKey($key)) {
                            if ($watch.ElapsedMilliseconds -ge $operationBudgetMilliseconds) {
                                $timedOut = $true
                                $script:nativeWaitTimedOut = $true
                            } else {
                                $diagnosticStage = 'termination-proof'
                                $termination = [Stcvrc.CvrJobProcess]::RequestTerminateExisting([int]$row.ProcessId,[long]$row.CreatedFileTime,[string]$row.Path)
                                if ([string]$termination.Outcome -notin @('request-sent','already-exited','not-found')) {
                                    throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                                }
                                $terminationRequests[$key] = $true
                            }
                        }
                    } elseif ($serviceStopped) {
                        foreach ($row in @($rows | Where-Object { $_.Kind -ne 'service' })) {
                            $key = "$($row.ProcessId)|$($row.CreatedFileTime)"
                            if ($terminationRequests.ContainsKey($key)) { continue }
                            if ($watch.ElapsedMilliseconds -ge $operationBudgetMilliseconds) {
                                $timedOut = $true
                                $script:nativeWaitTimedOut = $true
                                break
                            }
                            $diagnosticStage = 'termination-proof'
                            $termination = [Stcvrc.CvrJobProcess]::RequestTerminateExisting([int]$row.ProcessId,[long]$row.CreatedFileTime,[string]$row.Path)
                            if ([string]$termination.Outcome -notin @('request-sent','already-exited','not-found')) {
                                throw (New-CvrRunnerStopUnconfirmed -ElapsedMilliseconds $watch.ElapsedMilliseconds)
                            }
                            $terminationRequests[$key] = $true
                        }
                    }
                } else {
                    $timedOut = $true
                    $script:nativeWaitTimedOut = $true
                }
                if ($watch.ElapsedMilliseconds -ge $operationBudgetMilliseconds) {
                    $timedOut = $true
                    $script:nativeWaitTimedOut = $true
                }
            }
            $diagnosticStage = 'stop-proof'
            $sleepRemaining = $proofDeadlineMilliseconds - [int]$watch.ElapsedMilliseconds
            if ($sleepRemaining -lt 1) { break }
            Start-Sleep -Milliseconds ([Math]::Max(1,[Math]::Min(200,$sleepRemaining)))
        }
        throw (New-CvrRunnerStopUnconfirmed -TimedOut:$timedOut -ElapsedMilliseconds $watch.ElapsedMilliseconds)
    } catch {
        $errorTimedOut = $false
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) {
            $errorTimedOut = [bool]$_.Exception.TimedOut
        }
        $timedOut = ($timedOut -or $errorTimedOut -or $watch.ElapsedMilliseconds -ge $operationBudgetMilliseconds)
        if ($timedOut) { $script:nativeWaitTimedOut = $true }
        $diagnosticReason = if ($timedOut) {
            'timeout'
        } else {
            switch ($diagnosticStage) {
                'cim-read' { 'cim-read-failed' }
                'service-identity' { 'service-identity-refused' }
                'process-identity' { 'process-identity-refused' }
                'creation-time' { 'creation-time-invalid' }
                'service-stop' { 'service-stop-unconfirmed' }
                'service-delete' { 'service-delete-unconfirmed' }
                'termination-proof' { 'termination-unconfirmed' }
                default { 'stop-proof-unconfirmed' }
            }
        }
        Write-Host "STCVRC_RUNNER_STOP state=unconfirmed stage=$diagnosticStage reason=$diagnosticReason timedOut=$($timedOut.ToString().ToLowerInvariant()) operationMs=$([Math]::Min($watch.ElapsedMilliseconds,$operationBudgetMilliseconds)) proofMs=$($watch.ElapsedMilliseconds) result=FAIL"
        throw (New-CvrRunnerStopUnconfirmed -TimedOut:$timedOut -ElapsedMilliseconds $watch.ElapsedMilliseconds)
    } finally {
        $watch.Stop()
    }
}

function New-CvrIdleTransactionCapture {
    param(
        [Parameter(Mandatory)][string]$InstallDirectory,
        [Parameter(Mandatory)][object]$CoreShouldBeRunning,
        [Parameter(Mandatory)][string]$TargetIdentity,
        [Parameter(Mandatory)][string]$ExpectedTargetIdentity,
        [Parameter(Mandatory)][hashtable]$ExpectedPins,
        [Parameter(Mandatory)][hashtable]$PinnedFiles,
        [Parameter(Mandatory)][object]$CorePair,
        [Parameter(Mandatory)][object]$LegacyState
    )
    $verifiedDirectory = Get-InstalledCvrDirectory -ExpectedVersion '2.5.8'
    if ([IO.Path]::GetFullPath($verifiedDirectory) -ine [IO.Path]::GetFullPath($InstallDirectory)) {
        throw 'Idle baseline install directory differs from the pinned 2.5.8 directory.'
    }
    if ($CoreShouldBeRunning -isnot [bool] -or $CoreShouldBeRunning) {
        throw 'Idle target capture requires strict false intent.'
    }
    $guiSha = [string]$env:CVR_258_GUI_SHA256
    $guiPath = Join-Path $InstallDirectory 'clash-verge.exe'
    if ($guiSha -notmatch '^[0-9a-f]{64}$' -or
        (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $guiSha.ToLowerInvariant()) {
        throw 'Idle baseline CVR 2.5.8 GUI pin mismatch.'
    }

    Assert-CvrCorePairPreimage -Preimage $CorePair -Phase 'fresh idle capture'
    Assert-CvrLegacyState -Expected $LegacyState -Phase 'fresh idle capture'
    $observation = Get-CvrIdleBaselineObservation -Version '2.5.8' -InstallDirectory $InstallDirectory -CoreShouldBeRunning $CoreShouldBeRunning -ExpectedProgramFilesCoreSha256 ([string]$CorePair.programFiles.sha256) -ExpectedServiceCoreSha256 ([string]$CorePair.service.sha256)
    $capture = [PSCustomObject]@{
        installDirectory = [IO.Path]::GetFullPath($InstallDirectory)
        guiSha256 = $guiSha.ToLowerInvariant()
        targetIdentity = $TargetIdentity
        capturedAtUtc = [DateTime]::UtcNow
        coreShouldBeRunning = $CoreShouldBeRunning
        corePair = $CorePair
        legacyState = $LegacyState
        idleObservation = $observation
        pinnedFiles = $PinnedFiles
    }
    $null = Assert-CvrIdleTargetCapture -Capture $capture -ExpectedTargetIdentity $ExpectedTargetIdentity -ExpectedPins $ExpectedPins
    Assert-CvrCorePairPreimage -Preimage $CorePair -Phase 'fresh idle capture'
    Assert-CvrLegacyState -Expected $LegacyState -Phase 'fresh idle capture'
    return $capture
}

function Restore-CvrIdleTransaction {
    param([Parameter(Mandatory)]$Capture)
    if ($script:nativeProcessTreeClosureUnconfirmed) {
        $failure = $script:nativeProcessTreeClosureFailure
        if ($failure -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$failure.TreeStopped) { throw $failure }
        throw (New-CvrNativeProcessException -Role 'fixture-server' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false)
    }
    if ($Capture.coreShouldBeRunning -isnot [bool] -or $Capture.coreShouldBeRunning) {
        throw 'Captured idle intent is not the strict false Boolean.'
    }
    Stop-CvrRunnerRuntime
    $guiPath = Join-Path $Capture.installDirectory 'clash-verge.exe'
    $currentGuiSha = if (Test-Path -LiteralPath $guiPath -PathType Leaf) {
        (Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    } else { '' }
    if ($currentGuiSha -cne $Capture.guiSha256) {
        $restoredDirectory = Invoke-CvrInstaller -Version '2.5.8' -Arguments @('/S', '/P', '/UPDATE', '/NS')
        if ([IO.Path]::GetFullPath($restoredDirectory) -ine $Capture.installDirectory) {
            throw 'Pinned 2.5.8 idle GUI recovery changed the captured install directory.'
        }
        Stop-CvrRunnerRuntime
    }
    $verifiedDirectory = Get-InstalledCvrDirectory -ExpectedVersion '2.5.8'
    if ([IO.Path]::GetFullPath($verifiedDirectory) -ine $Capture.installDirectory) {
        throw 'Pinned 2.5.8 GUI did not return to the captured install directory.'
    }
    Restore-CvrCorePairPreimage -Preimage $Capture.corePair -HelperVersion '2.5.8'
    Restore-CvrLegacyState -State $Capture.legacyState
    $null = Install-CvrIdleService -Version '2.5.8' -InstallDirectory $Capture.installDirectory -ProgramFilesEntry $Capture.corePair.programFiles -CoreEntry $Capture.corePair.service -CoreShouldBeRunning $Capture.coreShouldBeRunning
    Assert-CvrCorePairPreimage -Preimage $Capture.corePair -Phase 'final idle rollback'
    Assert-CvrLegacyState -Expected $Capture.legacyState -Phase 'final idle rollback'
    $observation = Get-CvrIdleBaselineObservation -Version '2.5.8' -InstallDirectory $Capture.installDirectory -CoreShouldBeRunning $Capture.coreShouldBeRunning -ExpectedProgramFilesCoreSha256 $Capture.corePair.programFiles.sha256 -ExpectedServiceCoreSha256 $Capture.corePair.service.sha256
    $null = Assert-CvrIdleBaseline @observation
    return $observation
}

function Invoke-NativePhase {
    param(
        [ValidateSet('seed','exercise','recovery')][string]$Phase,
        [string]$InstallDirectory,
        [string]$ExpectedProgramFilesCoreSha,
        [string]$ExpectedServiceCoreSha,
        [string]$RecoveryServiceCorePreimagePath
    )
    $installedCore = Join-Path $InstallDirectory 'verge-mihomo.exe'
    $stagedCore = Join-Path $serviceData 'cores\\verge-mihomo.exe'
    foreach ($target in @(
        [PSCustomObject]@{ path=$installedCore; sha256=$ExpectedProgramFilesCoreSha },
        [PSCustomObject]@{ path=$stagedCore; sha256=$ExpectedServiceCoreSha }
    )) {
        if ($target.sha256 -notmatch '^[0-9a-f]{64}$' -or
            -not (Test-Path -LiteralPath $target.path -PathType Leaf) -or
            (Get-FileHash -LiteralPath $target.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $target.sha256) {
            throw "Refusing native $Phase phase before its separate original/candidate core SHA is verified."
        }
    }
    $started = [DateTime]::UtcNow
    $failure = $null
    try {
        if ($Phase -eq 'recovery') {
            & $nativeScript -Phase $Phase -ExpectedProgramFilesCoreSha256 $ExpectedProgramFilesCoreSha -ExpectedServiceCoreSha256 $ExpectedServiceCoreSha -RecoveryServiceCorePreimagePath $RecoveryServiceCorePreimagePath
        } else {
            & $nativeScript -Phase $Phase -ExpectedProgramFilesCoreSha256 $ExpectedProgramFilesCoreSha -ExpectedServiceCoreSha256 $ExpectedServiceCoreSha
        }
    } catch {
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) {
            $script:nativeProcessTreeClosureUnconfirmed = $true
            if (-not $script:nativeProcessTreeClosureFailure) { $script:nativeProcessTreeClosureFailure = $_.Exception }
            throw $_.Exception
        }
        $failure = $_.Exception.Message
        $script:nativeFailures.Add("$Phase`: $failure")
        Write-Host "Native $Phase phase failed; continuing the bounded recovery sequence: $failure" -ForegroundColor Red
    } finally {
        $ended = [DateTime]::UtcNow
        $script:nativeIntervals.Add([PSCustomObject]@{ phase=$Phase; startUtc=$started; endUtc=$ended })
        $script:phaseBoundaries.Add([PSCustomObject]@{ phase="native-$Phase"; startUtc=$started; endUtc=$ended })
    }
}
function Get-CoreStartDecision {
    param([string]$ProcessName, [DateTime]$CreatedUtc, [object[]]$Intervals)
    if ($ProcessName -ieq 'verge-mihomo-alpha.exe') {
        return [PSCustomObject]@{ allowed=$false; phase=$null; reason='alpha-forbidden' }
    }
    foreach ($interval in $Intervals) {
        if ($CreatedUtc -ge $interval.startUtc -and $CreatedUtc -le $interval.endUtc) {
            return [PSCustomObject]@{ allowed=$true; phase=$interval.phase; reason='native-interval' }
        }
    }
    return [PSCustomObject]@{ allowed=$false; phase=$null; reason='outside-native-interval' }
}
function Assert-CoreStartDecisionVectors {
    $now = [DateTime]::UtcNow
    $inside = @([PSCustomObject]@{ phase='fixture'; startUtc=$now.AddSeconds(-1); endUtc=$now.AddSeconds(1) })
    $outside = @([PSCustomObject]@{ phase='fixture'; startUtc=$now.AddSeconds(-3); endUtc=$now.AddSeconds(-2) })
    $vectors = @(
        [PSCustomObject]@{ processName='verge-mihomo.exe'; createdUtc=$now; intervals=$inside; expected=$true; reason='native core inside interval' },
        [PSCustomObject]@{ processName='verge-mihomo.exe'; createdUtc=$now; intervals=$outside; expected=$false; reason='core outside interval' },
        [PSCustomObject]@{ processName='verge-mihomo-alpha.exe'; createdUtc=$now; intervals=$inside; expected=$false; reason='Alpha inside interval' }
    )
    foreach ($vector in $vectors) {
        $decision = Get-CoreStartDecision -ProcessName $vector.processName -CreatedUtc $vector.createdUtc -Intervals $vector.intervals
        if ([bool]$decision.allowed -ne [bool]$vector.expected) {
            throw "Core-start policy self-check failed: $($vector.reason)."
        }
    }
}
Assert-CoreStartDecisionVectors

$processStartSource = 'STCVRC.CvrInstallSmoke.ProcessStart'
Register-CimIndicationEvent -Namespace 'root/cimv2' -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier $processStartSource | Out-Null
$script:legacyStateFixture = New-CvrSyntheticLegacyPreimage
$install258 = Invoke-CvrInstaller -Version '2.5.8' -Arguments @('/S', '/P', '/NS')
$script:installDirectory = $install258
$stockProgramFilesCore = Save-CvrSyntheticStockCore -InstallDirectory $install258
$stockHelper = Get-CvrServiceInstallHelper -Version '2.5.8'
if ([IO.Path]::GetFileName([string]$env:CUSTOM_CORE) -cne 'verge-mihomo.exe') { throw 'Fresh source-built core basename does not match the service helper contract.' }
$null = Invoke-CvrPinnedNativeHelper -Version '2.5.8' -FilePath $stockHelper.path -ExpectedSha256 $stockHelper.sha256 -ArgumentList @('--install-core',$env:CUSTOM_CORE,'--sha256',$coreSha) -OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000
Install-CandidateCore -InstallDirectory $install258 -Phase '2.5.8 baseline' -HelperVersion '2.5.8'
Invoke-NativePhase -Phase seed -InstallDirectory $install258 -ExpectedProgramFilesCoreSha $coreSha -ExpectedServiceCoreSha $coreSha
Set-CvrSyntheticSplitCorePreimage -InstallDirectory $install258 -StockCore $stockProgramFilesCore
Stop-CvrRunnerRuntime
Remove-CvrSyntheticLegacyPreimage -Fixture $script:legacyStateFixture
$script:legacyStateFixture = $null

$script:idleCoreShouldBeRunning = [bool]$false
$script:idleTargetIdentity = [Guid]::NewGuid().ToString('N')
$script:idleLegacyState = Get-CvrLegacyState
$script:idleCorePair = Get-CvrCorePairPreimage -InstallDirectory $install258
$helper258 = Get-CvrServiceInstallHelper -Version '2.5.8'
$helper2510 = Get-CvrServiceInstallHelper -Version '2.5.10'
$release258 = @($manifest.releases | Where-Object { [string]$_.version -ceq '2.5.8' })
$release2510 = @($manifest.releases | Where-Object { [string]$_.version -ceq '2.5.10' })
if ($release258.Count -ne 1 -or $release2510.Count -ne 1) { throw 'Idle target capture release pins are ambiguous.' }
$script:idleExpectedPins = @{
    gui258 = [string]$env:CVR_258_GUI_SHA256
    serviceExe258 = [string]$env:CVR_258_SERVICE_SHA256
    programFilesCore = [string]$script:idleCorePair.programFiles.sha256
    serviceCore = [string]$script:idleCorePair.service.sha256
    candidateCore = [string]$coreSha
    updateInstaller = [string]$release2510[0].assets.installer.sha256
    updateHelper = [string]$helper2510.sha256
    recoveryInstaller = [string]$release258[0].assets.installer.sha256
    recoveryHelper = [string]$helper258.sha256
}
$script:idlePinnedFiles = @{
    gui258 = (Join-Path $install258 'clash-verge.exe')
    serviceExe258 = (Join-Path $serviceData 'bin\clash-verge-service.exe')
    programFilesCore = [string]$script:idleCorePair.programFiles.path
    serviceCore = [string]$script:idleCorePair.service.path
    candidateCore = [string]$env:CUSTOM_CORE
    updateInstaller = [string]$installerPaths['2.5.10']
    updateHelper = [string]$helper2510.path
    recoveryInstaller = [string]$installerPaths['2.5.8']
    recoveryHelper = [string]$helper258.path
}
try {
    $idleSetupObservation = Install-CvrIdleService -Version '2.5.8' -InstallDirectory $install258 -ProgramFilesEntry $script:idleCorePair.programFiles -CoreEntry $script:idleCorePair.service -CoreShouldBeRunning $script:idleCoreShouldBeRunning
    $null = Assert-CvrIdleBaseline @idleSetupObservation
    Assert-CvrCorePairPreimage -Preimage $script:idleCorePair -Phase 'idle transaction setup'
    Assert-CvrLegacyState -Expected $script:idleLegacyState -Phase 'idle transaction setup'
} catch {
    try {
        Stop-CvrRunnerRuntime
        Restore-CvrCorePairPreimage -Preimage $script:idleCorePair -HelperVersion '2.5.8'
        Restore-CvrLegacyState -State $script:idleLegacyState
        Assert-CvrCorePairPreimage -Preimage $script:idleCorePair -Phase 'idle transaction setup recovery'
        Assert-CvrLegacyState -Expected $script:idleLegacyState -Phase 'idle transaction setup recovery'
    } catch {
        throw 'Idle transaction setup failed and its runner preimages did not verify.'
    }
    throw 'Idle transaction setup failed after restoring its runner preimages.'
}

$idleTransactionCallbacks = @{
    CaptureScript = { New-CvrIdleTransactionCapture -InstallDirectory $install258 -CoreShouldBeRunning $script:idleCoreShouldBeRunning -TargetIdentity $script:idleTargetIdentity -ExpectedTargetIdentity $script:idleTargetIdentity -ExpectedPins $script:idleExpectedPins -PinnedFiles $script:idlePinnedFiles -CorePair $script:idleCorePair -LegacyState $script:idleLegacyState }
    ActionScript = {
        param($capture)
        $null = Assert-CvrIdleTargetCapture -Capture $capture -ExpectedTargetIdentity $script:idleTargetIdentity -ExpectedPins $script:idleExpectedPins
        $originalCorePair = $capture.corePair
    Assert-CvrCorePairPreimage -Preimage $originalCorePair -Phase 'captured original 2.5.8 idle core pair'
    if ($originalCorePair.programFiles.sha256 -cne $stockProgramFilesCore.sha256) { throw 'Captured idle Program Files core differs from the pinned 2.5.8 stock preimage.' }
    if ($originalCorePair.programFiles.sha256 -ceq $coreSha) { throw 'Captured idle Program Files core must remain separate from the source-built service core.' }
    if ($originalCorePair.service.sha256 -cne $coreSha) { throw 'Captured idle service core differs from the fresh source-built bytes.' }
    Stop-CvrRunnerRuntime
    $install2510 = Invoke-CvrInstaller -Version '2.5.10' -Arguments @('/S', '/P', '/UPDATE', '/NS') -PreserveCorePair
    if ($install258 -ne $install2510) { throw 'CVR update changed the registered install directory.' }
    Install-CandidateCore -InstallDirectory $install2510 -Phase '2.5.10 update' -HelperVersion '2.5.10'
    Set-CvrSyntheticSplitCorePreimage -InstallDirectory $install2510 -StockCore $stockProgramFilesCore
    Invoke-CvrOverlayReinstall -InstallDirectory $install2510
    Install-CandidateCore -InstallDirectory $install2510 -Phase '2.5.10 overlay' -HelperVersion '2.5.10'
    Invoke-NativePhase -Phase exercise -InstallDirectory $install2510 -ExpectedProgramFilesCoreSha $coreSha -ExpectedServiceCoreSha $coreSha

    Stop-CvrRunnerRuntime
    $candidateProgramFilesCore = Join-Path $install2510 'verge-mihomo.exe'
    if (-not (Test-Path -LiteralPath $candidateProgramFilesCore -PathType Leaf) -or
        (Get-FileHash -LiteralPath $candidateProgramFilesCore -Algorithm SHA256).Hash.ToLowerInvariant() -cne $coreSha) {
        throw 'Candidate Program Files core changed after the 2.5.10 native exercise.'
    }
    $candidateServiceHelper = Get-CvrServiceInstallHelper -Version '2.5.10'
    $null = Invoke-CvrPinnedNativeHelper -Version '2.5.10' -FilePath $candidateServiceHelper.path -ExpectedSha256 $candidateServiceHelper.sha256 -ArgumentList @('--install-core',$env:CUSTOM_CORE,'--sha256',$coreSha) -OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000
    $candidateServiceCore = Join-Path $serviceData 'cores\verge-mihomo.exe'
    if (-not (Test-Path -LiteralPath $candidateServiceCore -PathType Leaf) -or
        (Get-FileHash -LiteralPath $candidateServiceCore -Algorithm SHA256).Hash.ToLowerInvariant() -cne $coreSha) {
        throw 'Candidate service core SHA256 mismatch before idle preimage capture.'
    }
    $candidateCorePair = Get-CvrCorePairPreimage -InstallDirectory $install2510
    if ($candidateCorePair.programFiles.sha256 -cne $coreSha -or $candidateCorePair.service.sha256 -cne $coreSha) {
        throw 'The idle 2.5.10 candidate pair differs from the fresh source-built SHA256.'
    }
    $candidateIdleObservation = Install-CvrIdleService -Version '2.5.10' -InstallDirectory $install2510 -ProgramFilesEntry $candidateCorePair.programFiles -CoreEntry $candidateCorePair.service -CoreShouldBeRunning $false
    $null = Assert-CvrIdleBaseline @candidateIdleObservation
    Stop-CvrRunnerRuntime

    Install-CandidateCore -InstallDirectory $install2510 -Phase '2.5.10 before recovery' -HelperVersion '2.5.10'
    Set-CvrSyntheticSplitCorePreimage -InstallDirectory $install258 -StockCore $stockProgramFilesCore
    $installRecovered = Invoke-CvrInstaller -Version '2.5.8' -Arguments @('/S', '/P', '/UPDATE', '/NS') -PreserveCorePair
    if ($installRecovered -ne $install258) { throw 'CVR recovery changed the registered install directory.' }
    Restore-CvrCorePairPreimage -Preimage $originalCorePair -HelperVersion '2.5.8'
    Assert-CvrCorePairPreimage -Preimage $originalCorePair -Phase 'original pair after recovery'
    Assert-NoService
    Assert-NoCvrProcesses
    Invoke-NativePhase -Phase recovery -InstallDirectory $installRecovered -ExpectedProgramFilesCoreSha $originalCorePair.programFiles.sha256 -ExpectedServiceCoreSha $originalCorePair.service.sha256 -RecoveryServiceCorePreimagePath $originalCorePair.service.backup
    Assert-CvrCorePairPreimage -Preimage $originalCorePair -Phase 'original pair after native recovery'
    }
    RestoreScript = { param($capture) Restore-CvrIdleTransaction -Capture $capture }
    VerifyScript = {
        param($capture, $restored)
        if ($restored.CoreShouldBeRunning -isnot [bool] -or $restored.CoreShouldBeRunning -cne $capture.coreShouldBeRunning) {
            throw 'Restored idle owner intent differs from the captured intent.'
        }
        $null = Assert-CvrIdleBaseline @restored
        Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'shared idle transaction verification'
        Assert-CvrLegacyState -Expected $capture.legacyState -Phase 'shared idle transaction verification'
        return $true
    }
}
$idleTransactionResult = Invoke-CvrIdleTransaction @idleTransactionCallbacks
$idleBaselineCapture = $idleTransactionResult.Capture
$originalCorePair = $idleBaselineCapture.corePair
$transactionFailure = $idleTransactionResult.ActionFailure
$idleRestoreFailure = $idleTransactionResult.RestoreFailure
if ($transactionFailure) { Write-Host "Candidate update/recovery transaction failed: $transactionFailure" -ForegroundColor Red }
if ($idleRestoreFailure) { Write-Host "Captured idle baseline restore failed: $idleRestoreFailure" -ForegroundColor Red }

# WMI indication delivery is asynchronous; drain until stable, with a hard bound.
$drainDeadline = [DateTime]::UtcNow.AddSeconds(8)
$stableSince = [DateTime]::UtcNow
$lastEventCount = -1
while ([DateTime]::UtcNow -lt $drainDeadline) {
    $currentCount = @(Get-Event -SourceIdentifier $processStartSource -ErrorAction SilentlyContinue).Count
    if ($currentCount -ne $lastEventCount) { $lastEventCount=$currentCount; $stableSince=[DateTime]::UtcNow }
    elseif (([DateTime]::UtcNow - $stableSince).TotalSeconds -ge 2) { break }
    Start-Sleep -Milliseconds 100
}
$processEvents = @(Get-Event -SourceIdentifier $processStartSource -ErrorAction SilentlyContinue)
Unregister-Event -SourceIdentifier $processStartSource -ErrorAction SilentlyContinue
$processEvents | Remove-Event -ErrorAction SilentlyContinue
$coreEvents = [Collections.Generic.List[object]]::new()
$coreStartIntervals = $script:nativeIntervals.ToArray() + $script:overlayIntervals.ToArray()
foreach ($event in $processEvents) {
    $newEvent = $event.SourceEventArgs.NewEvent
    $processName = [string]$newEvent.ProcessName
    if ($processName -notmatch '^(?i:verge-mihomo|verge-mihomo-alpha)\.exe$') { continue }
    $rawTime = $newEvent.TIME_CREATED
    if ($null -eq $rawTime) {
        $script:nativeFailures.Add("Core process start event for $processName had no WMI TIME_CREATED value.")
        continue
    }
    try { $created = [DateTime]::FromFileTimeUtc([Int64]$rawTime) }
    catch { $script:nativeFailures.Add("Could not decode process start time for ${processName}: ${rawTime}"); continue }
    $decision = Get-CoreStartDecision -ProcessName $processName -CreatedUtc $created -Intervals $coreStartIntervals
    $coreEvents.Add([PSCustomObject]@{ name=$processName; pid=$newEvent.ProcessID; timeUtc=$created; allowedPhase=$decision.phase; decision=$decision.reason })
    if (-not $decision.allowed) {
        $script:nativeFailures.Add("Rejected core process start ($($decision.reason)): $processName pid=$($newEvent.ProcessID) at $($created.ToString('o')).")
    }
}
foreach ($interval in $script:nativeIntervals) {
    $phaseStarts = @($coreEvents | Where-Object { $_.allowedPhase -eq $interval.phase -and $_.name -ieq 'verge-mihomo.exe' })
    if (-not $phaseStarts.Count) { $script:nativeFailures.Add("No core process-start event was observed inside native phase $($interval.phase); process-start monitoring did not establish coverage.") }
}

$summary = @(
    '## Bounded CVR install/update/native acceptance/recovery',
    '- Exercised valid synthetic profiles, DNS override confirmation/on/off, GLOBAL selector persistence, explicit synthetic TUN traffic, and 2.5.8 recovery on the disposable windows-2022 runner.',
    '- Native core starts were allowed only within phase intervals after the installed and service-staged executable hashes matched the fresh source-built core; every Alpha start is forbidden.',
    '- Default routes and physical DNS are compared before and after; the synthetic route is limited to 198.18.0.0/16.',
    '- Synthetic NSIS side-effect check ran against the isolated initial preimage; update/recovery transactions captured and restored their actual window-state files, ACLs, and autorun values.',
    '- Captured an intentionally idle pinned 2.5.8 baseline after seed, including separate Program Files/service core bytes and ACLs, GUI pin, legacy state, Running service identity, no GUI/core process, and no owned controller listener.',
    '- The shared idle transaction helper restores and verifies captured preimages after the update/recovery action, including when that action fails.',
    '- Updated and exercised the fresh source-built candidate through pinned 2.5.10; verified its post-exercise idle service state before recovery.',
    '- The final recovery restores the captured 2.5.8 GUI, both exact core preimages/ACLs, captured legacy state, and verified idle service state even when update/recovery throws.',
    '- The public runner uses only synthetic acceptance inputs; no private pins/data, production profiles, external VPN endpoints, secrets, paid runners, Actions cache or artifacts.'
)
foreach ($boundary in $script:phaseBoundaries) { $summary += "- Phase $($boundary.phase): $($boundary.startUtc.ToString('o')) .. $($boundary.endUtc.ToString('o'))." }
foreach ($interval in $coreStartIntervals) { $summary += "- Allowed core-start interval $($interval.phase): $($interval.startUtc.ToString('o')) .. $($interval.endUtc.ToString('o'))." }
foreach ($event in $coreEvents) {
    $eventPhase = if ($event.allowedPhase) { $event.allowedPhase } else { 'none' }
    $summary += "- Core process event $($event.name) pid=$($event.pid) at $($event.timeUtc.ToString('o')); native phase=$eventPhase."
}
if ($script:nativeFailures.Count) { $summary += '- Native/process-start acceptance: FAIL.'; $summary += $script:nativeFailures | ForEach-Object { "- Failure: $_" } }
else { $summary += '- Native/process-start acceptance: PASS.' }
if ($script:nativeProcessTreeClosureUnconfirmed) {
    Write-Host 'STCVRC_NATIVE_TRANSACTION_CLEANUP outcome=suppressed reason=process-tree-unconfirmed'
} elseif ($script:legacyStateFixture) {
    Remove-CvrSyntheticLegacyPreimage -Fixture $script:legacyStateFixture
}
if ($transactionFailure) { $summary += "- Candidate update/recovery transaction: FAIL — $transactionFailure" } else { $summary += '- Candidate update/recovery transaction: PASS.' }
if ($idleRestoreFailure) { $summary += "- Captured idle baseline restore: FAIL — $idleRestoreFailure" } else { $summary += '- Captured idle baseline restore: PASS.' }
Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $summary
if ($script:nativeFailures.Count -or $transactionFailure -or $idleRestoreFailure) {
    throw "Native/transaction acceptance failed. Native: $($script:nativeFailures -join ' | '); transaction: $transactionFailure; idle restore: $idleRestoreFailure"
}
