[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageRoot,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPackageManifestSha256
)

$ErrorActionPreference = 'Stop'
$stageBinding = $null
$phase = 'stage-root'
$redObserved = $false
$unexpectedAcceptance = $false
$fixtureFailureType = $null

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
    if ($manifestHash -cne $ExpectedPackageManifestSha256.ToLowerInvariant()) { throw 'manifest-pin' }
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
        $path = Join-Path $stagePath ($relativePath.Replace('/', ''))
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or
            (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'required-stage-file'
        }
        $actualSha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        if ($actualSha256 -ine ([string]$entries[0].sha256).ToLowerInvariant()) { throw 'required-stage-hash' }
    }

    $networkLabRoot = Join-Path $stagePath 'tools
etwork-lab'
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
    $stageBinding = Get-CvrIdlePackageStageBinding -StageRoot $stagePath -ExpectedStageRoot $stagePath -ExpectedPackageManifestSha256 $ExpectedPackageManifestSha256

    $phase = 'callback-boundary'
    $testHash = 'a' * 64
    $applyArguments = @{
        CaptureReceiptPath = Join-Path $stagePath 'localissue135-capture.json'
        PlanPath = Join-Path $stagePath 'localissue135-plan.json'
        PreflightReceiptPath = Join-Path $stagePath 'localissue135-preflight.json'
        ExpectedPlanSha256 = $testHash
        ExpectedStageRoot = $stagePath
        ExpectedPackageManifestSha256 = $ExpectedPackageManifestSha256
        ExpectedTargetIdentity = 'stcvrc-issue135-data-only-red'
        ExpectedPins = [ordered]@{}
        ExpectedCandidateGuiSha256 = $testHash
        ExpectedCandidateServiceExeSha256 = $testHash
        RequiredCandidateProbes = @('dns')
    }
    try {
        $null = Invoke-CvrIdlePreflightTargetAcceptance @applyArguments
        $unexpectedAcceptance = $true
    } catch {
        $failure = $_.Exception.GetBaseException()
        $hasCallbackBoundary = $failure.GetType().FullName -ceq 'System.Management.Automation.ParameterBindingException' -and
            [string]$failure.Message -match 'CandidateTrafficScript|RecoveryVerificationScript'
        if ($hasCallbackBoundary) {
            $redObserved = $true
        } else {
            throw
        }
    }
} catch {
    $fixtureFailureType = $_.Exception.GetBaseException().GetType().Name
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
    [Console]::Error.WriteLine(('CVR_ISSUE_135_FIXTURE_INVALID: phase={0} type={1}' -f $phase, $fixtureFailureType))
    exit 2
}
if ($unexpectedAcceptance) {
    [Console]::Error.WriteLine('CVR_ISSUE_135_RED_NOT_REPRODUCED: staged acceptance accepted data-only input before the planned implementation.')
    exit 3
}
if ($redObserved) {
    [Console]::Error.WriteLine('CVR_ISSUE_135_RED: verified staged acceptance still requires caller-provided callback code.')
    exit 1
}
[Console]::Error.WriteLine('CVR_ISSUE_135_FIXTURE_INVALID: callback-boundary result was not classified.')
exit 2
