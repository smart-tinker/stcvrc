[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageRoot,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPackageManifestSha256
)

$ErrorActionPreference = 'Stop'
$stageManifestSha256 = $ExpectedPackageManifestSha256
$stageBinding = $null
$phase = 'stage-root'
$redObserved = $false
$fixtureFailureType = $null
$fixtureFailureCommand = 'unknown'
$fixtureFailureParameter = 'unknown'
$fixtureFailureErrorId = 'unknown'
$fixtureFailureLine = 0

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

    $phase = 'capture-plan-preflight-callback-boundary'
    $preflightTestPath = Join-Path $PSScriptRoot 'test_windows_idle_preflight.ps1'
    $verifiedTargetOperatorPath = Join-Path $networkLabRoot 'windows_idle_preflight_target_operator.ps1'
    try {
        $null = & $preflightTestPath -Issue135ApplyRed -Issue135VerifiedTargetOperatorPath $verifiedTargetOperatorPath -Issue135VerifiedStageRoot $stagePath -Issue135ExpectedPackageManifestSha256 $stageManifestSha256
    } catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure.GetType().FullName -ceq 'System.Management.Automation.RuntimeException' -and
            [string]$failure.Message -ceq 'CVR_ISSUE_135_RED') {
            $redObserved = $true
        } else {
            throw
        }
    }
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
    [Console]::Error.WriteLine(('CVR_ISSUE_135_FIXTURE_INVALID: phase={0} type={1} command={2} parameter={3} errorId={4} line={5}' -f $phase, $fixtureFailureType, $fixtureFailureCommand, $fixtureFailureParameter, $fixtureFailureErrorId, $fixtureFailureLine))
    exit 2
}
if ($redObserved) {
    [Console]::Error.WriteLine('CVR_ISSUE_135_RED: verified staged acceptance still requires caller-provided callback code.')
    exit 1
}
[Console]::Error.WriteLine('CVR_ISSUE_135_FIXTURE_INVALID: callback-boundary result was not classified.')
exit 2
