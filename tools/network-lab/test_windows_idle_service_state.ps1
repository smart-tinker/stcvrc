$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.ServiceProcess

$installerPath = Join-Path $PSScriptRoot 'windows_install_update.ps1'
if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
    throw 'Synthetic idle-service test cannot locate the installer source.'
}
$tokens = $null
$parseErrors = $null
$installerAst = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
$installFunctions = @($installerAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'Install-CvrIdleService'
}, $true))
if ($installFunctions.Count -ne 1) {
    throw 'Synthetic idle-service test cannot find the production install function in the source AST.'
}
$installFunctionText = [string]$installFunctions[0].Extent.Text
$functionTokens = $null
$functionParseErrors = $null
$functionAst = [System.Management.Automation.Language.Parser]::ParseInput($installFunctionText, [ref]$functionTokens, [ref]$functionParseErrors)
if ($functionParseErrors.Count -gt 0 -or $null -eq $functionAst) {
    throw 'Synthetic idle-service test cannot parse the extracted production install function in PowerShell 5.1.'
}
$parsedInstallFunctions = @($functionAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'Install-CvrIdleService'
}, $true))
if ($parsedInstallFunctions.Count -ne 1) {
    throw 'Synthetic idle-service test did not isolate exactly one production install function.'
}
$nativeCalls = @($parsedInstallFunctions[0].FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-CvrPinnedNativeHelper' }, $true))
$guardCalls = @($parsedInstallFunctions[0].FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-CvrIdleServiceActionWithStateGuard' }, $true))
if ($nativeCalls.Count -ne 1 -or $guardCalls.Count -ne 1) { throw 'Synthetic idle-service test cannot verify the production helper boundary and state guard.' }
. ([ScriptBlock]::Create($installFunctionText))
$stateHelperPath = Join-Path $PSScriptRoot 'windows_idle_service_state.ps1'
if (-not (Test-Path -LiteralPath $stateHelperPath -PathType Leaf)) { throw 'Synthetic idle-service state helper is missing.' }
. $stateHelperPath

$script:fixtureSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
$script:helperCalls = 0
$script:serviceReads = 0
$script:baselineCalls = 0
$script:helperBoundarySentinel = 'SyntheticPinnedHelperBoundaryReached'
$script:helperMode = 'boundary'
$script:serviceData = $null
$script:fakeHelper = [PSCustomObject]@{ path='synthetic-helper.exe'; sha256=('a' * 64) }

function Get-CvrServiceInstallHelper {
    param([string]$Version)
    return $script:fakeHelper
}
function Invoke-CvrPinnedNativeHelper {
    [CmdletBinding()]
    param(
        [string]$Version,
        [string]$FilePath,
        [string]$ExpectedSha256,
        [string[]]$ArgumentList,
        [int]$OperationTimeoutMilliseconds,
        [int]$CleanupTimeoutMilliseconds
    )
    $script:helperCalls++
    if ($script:helperMode -ceq 'write-positive') {
        $ownerKey = Get-CvrIdleServiceOwnerKey -Sid $script:fixtureSid
        $ownerDirectory = Join-Path (Join-Path $script:serviceData 'users') $ownerKey
        $null = New-Item -ItemType Directory -Path $ownerDirectory -Force
        $state = [ordered]@{ core_should_be_running=$true; last_clash_config=$null; last_writer_config=$null; generation=[long]1; updated_at=[long]1 }
        [IO.File]::WriteAllText((Join-Path $ownerDirectory 'desired-state.json'), (ConvertTo-Json -InputObject $state -Depth 8 -Compress), [System.Text.UTF8Encoding]::new($false))
        return
    }
    throw $script:helperBoundarySentinel
}
function Get-Service {
    [CmdletBinding()]
    param([string]$Name)
    if ($Name -cne 'clash_verge_service') { throw 'Synthetic test received an unexpected service query.' }
    $script:serviceReads++
    if ($script:serviceReads -eq 1) { return $null }
    return [PSCustomObject]@{ Status=[System.ServiceProcess.ServiceControllerStatus]::Running }
}
function Get-Acl {
    [CmdletBinding()]
    param([string]$LiteralPath)
    return [PSCustomObject]@{ Sddl=$script:fixtureSddl }
}
function Set-Acl {
    [CmdletBinding()]
    param([string]$LiteralPath,[object]$AclObject)
    throw 'Synthetic idle-service test must not change ACLs.'
}
function Get-CvrIdleBaselineObservation {
    param(
        [string]$Version,
        [string]$InstallDirectory,
        [object]$CoreShouldBeRunning,
        [string]$ExpectedProgramFilesCoreSha256,
        [string]$ExpectedServiceCoreSha256
    )
    $script:baselineCalls++
    return @{ CoreShouldBeRunning=$CoreShouldBeRunning }
}

$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('cvr-idle-service-state-' + [Guid]::NewGuid().ToString('N'))
$script:serviceData = Join-Path $fixtureRoot 'service-state'
$installDirectory = Join-Path $fixtureRoot 'install'
$programFilesCore = Join-Path $fixtureRoot 'program-files-core.exe'
$serviceBackup = Join-Path $fixtureRoot 'verge-mihomo.exe'
$serviceCore = Join-Path (Join-Path $script:serviceData 'cores') 'verge-mihomo.exe'
$syntheticBytes = [Text.Encoding]::UTF8.GetBytes('synthetic-core-preimage')
$script:fixtureSid = 'S-1-5-21-1357913579-2468024680-1122334455-1001'
$script:identity = [PSCustomObject]@{ User=[PSCustomObject]@{ Value=$script:fixtureSid } }
$script:helperMode = 'boundary'
$script:fixtureSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'

function Get-CvrFixtureFailureType {
    param([object]$Failure)
    $exceptionType = if ($Failure -and $Failure.Exception) { $Failure.Exception.GetType().FullName } else { '' }
    switch ($exceptionType) {
        'System.Management.Automation.RuntimeException' { return 'runtime' }
        'System.Management.Automation.CommandNotFoundException' { return 'command-not-found' }
        'System.Management.Automation.ParameterBindingException' { return 'parameter-binding' }
        'System.Management.Automation.PSInvalidCastException' { return 'invalid-cast' }
        'System.Management.Automation.MethodInvocationException' { return 'method-invocation' }
        'System.IO.IOException' { return 'io' }
        'System.UnauthorizedAccessException' { return 'access' }
        default { return 'other' }
    }
}
function Reset-CvrFixtureState {
    foreach ($entry in @(Get-ChildItem -LiteralPath $script:serviceData -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $entry.FullName -Recurse -Force -ErrorAction Stop
    }
    $null = New-Item -ItemType Directory -Path (Join-Path $script:serviceData 'cores') -Force
    [IO.File]::WriteAllBytes($serviceCore, $syntheticBytes)
    $script:helperCalls = 0
    $script:serviceReads = 0
    $script:baselineCalls = 0
    $script:helperMode = 'boundary'
}
function Write-CvrFixtureOwner {
    param(
        [string]$Sid,
        [switch]$BadGeneration,
        [switch]$BadSessionToken,
        [switch]$OmitDefaultedFields
    )
    $key = Get-CvrIdleServiceOwnerKey -Sid $Sid
    $owner = [ordered]@{
        owner_key=$key
        identity=[ordered]@{ Windows=[ordered]@{ sid=$Sid } }
        app_data_root='synthetic-appdata'
    }
    if (-not $OmitDefaultedFields) {
        $owner['generation'] = [long]1
        $owner['session_token_hash'] = ''
    }
    if ($BadGeneration) { $owner['generation'] = 'not-a-number' }
    if ($BadSessionToken) { $owner['session_token_hash'] = [long]1 }
    [IO.File]::WriteAllText((Join-Path $script:serviceData 'active-owner.json'), (ConvertTo-Json -InputObject $owner -Depth 8 -Compress), [System.Text.UTF8Encoding]::new($false))
}
function Write-CvrFixtureDesiredDocument {
    param([bool]$IncludeIntent,[object]$IntentValue)
    $key = Get-CvrIdleServiceOwnerKey -Sid $script:fixtureSid
    $ownerDirectory = Join-Path (Join-Path $script:serviceData 'users') $key
    $null = New-Item -ItemType Directory -Path $ownerDirectory -Force
    $desired = [ordered]@{
        last_clash_config=$null
        last_writer_config=$null
        generation=[long]1
        updated_at=[long]1
    }
    if ($IncludeIntent) { $desired['core_should_be_running'] = $IntentValue }
    [IO.File]::WriteAllText((Join-Path $ownerDirectory 'desired-state.json'), (ConvertTo-Json -InputObject $desired -Depth 8 -Compress), [System.Text.UTF8Encoding]::new($false))
}
function Write-CvrFixtureDesiredState {
    param([bool]$ShouldRun)
    Write-CvrFixtureDesiredDocument -IncludeIntent $true -IntentValue $ShouldRun
}
function Invoke-CvrFixtureInstall {
    $failure = $null
    try {
        $null = Install-CvrIdleService -Version '2.5.8' -InstallDirectory $installDirectory -ProgramFilesEntry $programFilesEntry -CoreEntry $coreEntry -CoreShouldBeRunning $false
    } catch { $failure = $_ }
    return $failure
}
function Assert-CvrFixtureBoundary {
    param([string]$Case,[object]$Failure)
    if ($script:helperCalls -ne 1 -or $script:serviceReads -ne 1 -or $script:baselineCalls -ne 0 -or
        -not $Failure -or $Failure.Exception.Message -cne $script:helperBoundarySentinel) {
        $line = if ($Failure) { [int]$Failure.InvocationInfo.ScriptLineNumber } else { 0 }
        throw "Synthetic $Case failed; helperCalls=$($script:helperCalls) serviceReads=$($script:serviceReads) baselineCalls=$($script:baselineCalls) type=$(Get-CvrFixtureFailureType -Failure $Failure) line=$line stage=helper-boundary."
    }
}
function Assert-CvrFixtureBlocked {
    param([string]$Case,[string]$ExpectedMessage,[object]$Failure)
    if ($script:helperCalls -ne 0 -or $script:serviceReads -ne 1 -or
        -not $Failure -or $Failure.Exception.Message -cne $ExpectedMessage) {
        $line = if ($Failure) { [int]$Failure.InvocationInfo.ScriptLineNumber } else { 0 }
        throw "Synthetic $Case failed; helperCalls=$($script:helperCalls) serviceReads=$($script:serviceReads) baselineCalls=$($script:baselineCalls) type=$(Get-CvrFixtureFailureType -Failure $Failure) line=$line stage=before-helper."
    }
}

try {
    $null = New-Item -ItemType Directory -Path $fixtureRoot
    $null = New-Item -ItemType Directory -Path $installDirectory
    $null = New-Item -ItemType Directory -Path (Join-Path $script:serviceData 'cores')
    [IO.File]::WriteAllBytes($programFilesCore, $syntheticBytes)
    [IO.File]::WriteAllBytes($serviceBackup, $syntheticBytes)
    [IO.File]::WriteAllBytes($serviceCore, $syntheticBytes)
    $coreSha = (Get-FileHash -LiteralPath $serviceBackup -Algorithm SHA256).Hash.ToLowerInvariant()
    $programFilesEntry = [PSCustomObject]@{ path=$programFilesCore; sha256=$coreSha; sddl=$script:fixtureSddl; acl=[PSCustomObject]@{} }
    $coreEntry = [PSCustomObject]@{ backup=$serviceBackup; sha256=$coreSha; sddl=$script:fixtureSddl; acl=[PSCustomObject]@{} }

    Reset-CvrFixtureState
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBoundary -Case 'missing-default-false' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureDesiredState -ShouldRun $true
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'expected-owner-positive-without-active-owner' -ExpectedMessage 'Idle service saved intent requests a running core.' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureOwner -Sid $script:fixtureSid
    Write-CvrFixtureDesiredState -ShouldRun $true
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'matching-active-owner-positive-red-input' -ExpectedMessage 'Idle service saved intent requests a running core.' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureOwner -Sid $script:fixtureSid -OmitDefaultedFields
    Write-CvrFixtureDesiredState -ShouldRun $false
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBoundary -Case 'active-owner-defaulted-owner-fields-and-explicit-false' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureOwner -Sid $script:fixtureSid -BadGeneration
    Write-CvrFixtureDesiredState -ShouldRun $false
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'active-owner-generation-wrong-type' -ExpectedMessage 'Idle service active owner is invalid.' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureOwner -Sid $script:fixtureSid -BadSessionToken
    Write-CvrFixtureDesiredState -ShouldRun $false
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'active-owner-session-token-wrong-type' -ExpectedMessage 'Idle service active owner is invalid.' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureOwner -Sid 'S-1-5-21-1029384756-5647382910-6677889900-1002'
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'unknown-active-owner' -ExpectedMessage 'Idle service active owner does not match the runner.' -Failure $failure

    Reset-CvrFixtureState
    $null = New-Item -ItemType Directory -Path (Join-Path $script:serviceData 'active-owner.json')
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'unreadable-active-owner' -ExpectedMessage 'Idle service active owner is unreadable.' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureDesiredDocument -IncludeIntent $false -IntentValue $null
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'existing-desired-state-missing-required-boolean' -ExpectedMessage 'Idle service saved intent is invalid.' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureDesiredDocument -IncludeIntent $true -IntentValue 'false'
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'existing-desired-state-boolean-wrong-type' -ExpectedMessage 'Idle service saved intent is invalid.' -Failure $failure

    Reset-CvrFixtureState
    $script:helperMode = 'write-positive'
    $failure = Invoke-CvrFixtureInstall
    if ($script:helperCalls -ne 1 -or $script:serviceReads -ne 1 -or $script:baselineCalls -ne 0 -or
        -not $failure -or $failure.Exception.Message -cne 'Idle service saved intent requests a running core.') {
        $line = if ($failure) { [int]$failure.InvocationInfo.ScriptLineNumber } else { 0 }
        throw "Synthetic post-helper-positive-intent failed; helperCalls=$($script:helperCalls) serviceReads=$($script:serviceReads) baselineCalls=$($script:baselineCalls) type=$(Get-CvrFixtureFailureType -Failure $failure) line=$line stage=post-helper."
    }

    Write-Output 'PASS: missing files retain the pinned false default; positive or malformed intent and unknown owners are refused before the helper; explicit false passes; post-helper replay is rejected.'
} finally {
    if (Test-Path -LiteralPath $fixtureRoot) {
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction Stop
    }
}
