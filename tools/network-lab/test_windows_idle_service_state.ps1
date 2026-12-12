$ErrorActionPreference = 'Stop'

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
. ([ScriptBlock]::Create($installFunctionText))

$script:fixtureSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
$script:helperCalls = 0
$script:serviceReads = 0
$script:helperBoundarySentinel = 'SyntheticPinnedHelperBoundaryReached'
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
    return @{ CoreShouldBeRunning=$CoreShouldBeRunning }
}

$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('cvr-idle-service-state-' + [Guid]::NewGuid().ToString('N'))
$script:serviceData = Join-Path $fixtureRoot 'service-state'
$installDirectory = Join-Path $fixtureRoot 'install'
$programFilesCore = Join-Path $fixtureRoot 'program-files-core.exe'
$serviceBackup = Join-Path $fixtureRoot 'verge-mihomo.exe'
$serviceCoreDirectory = Join-Path $script:serviceData 'cores'
$serviceCore = Join-Path $serviceCoreDirectory 'verge-mihomo.exe'
$syntheticBytes = [Text.Encoding]::UTF8.GetBytes('synthetic-core-preimage')
$unusedSddl = $script:fixtureSddl

try {
    $null = New-Item -ItemType Directory -Path $fixtureRoot
    $null = New-Item -ItemType Directory -Path $script:serviceData
    $null = New-Item -ItemType Directory -Path $installDirectory
    $null = New-Item -ItemType Directory -Path $serviceCoreDirectory
    [IO.File]::WriteAllBytes($programFilesCore, $syntheticBytes)
    [IO.File]::WriteAllBytes($serviceBackup, $syntheticBytes)
    [IO.File]::WriteAllBytes($serviceCore, $syntheticBytes)

    $coreSha = (Get-FileHash -LiteralPath $serviceBackup -Algorithm SHA256).Hash.ToLowerInvariant()
    $programFilesEntry = [PSCustomObject]@{
        path=$programFilesCore
        sha256=$coreSha
        sddl=$unusedSddl
        acl=[PSCustomObject]@{}
    }
    $coreEntry = [PSCustomObject]@{
        backup=$serviceBackup
        sha256=$coreSha
        sddl=$unusedSddl
        acl=[PSCustomObject]@{}
    }

    $script:helperCalls = 0
    $script:serviceReads = 0
    $failureRecord = $null
    try {
        $null = Install-CvrIdleService -Version '2.5.8' -InstallDirectory $installDirectory -ProgramFilesEntry $programFilesEntry -CoreEntry $coreEntry -CoreShouldBeRunning $false
    } catch {
        $failureRecord = $_
    }
    if ($script:helperCalls -ne 1 -or -not $failureRecord -or
        $failureRecord.Exception.Message -cne $script:helperBoundarySentinel) {
        $exceptionType = if ($failureRecord -and $failureRecord.Exception) { $failureRecord.Exception.GetType().FullName } else { '' }
        $allowedType = switch ($exceptionType) {
            'System.Management.Automation.RuntimeException' { 'runtime'; break }
            'System.Management.Automation.CommandNotFoundException' { 'command-not-found'; break }
            'System.Management.Automation.ParameterBindingException' { 'parameter-binding'; break }
            'System.Management.Automation.PSInvalidCastException' { 'invalid-cast'; break }
            'System.IO.IOException' { 'io'; break }
            'System.UnauthorizedAccessException' { 'access'; break }
            default { 'other' }
        }
        $line = if ($failureRecord) { [int]$failureRecord.InvocationInfo.ScriptLineNumber } else { 0 }
        $stage = if ($script:helperCalls -gt 0) { 'after-helper' } else { 'before-helper' }
        throw "No-owner synthetic install failed; helperCalls=$($script:helperCalls) serviceReads=$($script:serviceReads) type=$allowedType line=$line stage=$stage."
    }

    $sid = 'S-1-5-21-1357913579-2468024680-1122334455-1001'
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $ownerKey = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid)))).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
    $ownerDirectory = Join-Path (Join-Path $script:serviceData 'users') $ownerKey
    $null = New-Item -ItemType Directory -Path $ownerDirectory -Force
    $activeOwner = [ordered]@{
        owner_key=$ownerKey
        identity=[ordered]@{ Windows=[ordered]@{ sid=$sid } }
        app_data_root='synthetic-appdata'
        generation=[long]1
        session_token_hash=''
    }
    $desiredState = [ordered]@{
        core_should_be_running=$true
        last_clash_config=$null
        last_writer_config=$null
        generation=[long]1
        updated_at=[long]1
    }
    [IO.File]::WriteAllText((Join-Path $script:serviceData 'active-owner.json'),(ConvertTo-Json -InputObject $activeOwner -Depth 8 -Compress),[Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $ownerDirectory 'desired-state.json'),(ConvertTo-Json -InputObject $desiredState -Depth 8 -Compress),[Text.Encoding]::UTF8)

    $script:helperCalls = 0
    $script:serviceReads = 0
    $failureRecord = $null
    try {
        $null = Install-CvrIdleService -Version '2.5.8' -InstallDirectory $installDirectory -ProgramFilesEntry $programFilesEntry -CoreEntry $coreEntry -CoreShouldBeRunning $false
    } catch {
        $failureRecord = $_
    }
    if ($script:helperCalls -ne 1 -or -not $failureRecord -or
        $failureRecord.Exception.Message -cne $script:helperBoundarySentinel) {
        $exceptionType = if ($failureRecord -and $failureRecord.Exception) { $failureRecord.Exception.GetType().FullName } else { '' }
        $allowedType = switch ($exceptionType) {
            'System.Management.Automation.RuntimeException' { 'runtime'; break }
            'System.Management.Automation.CommandNotFoundException' { 'command-not-found'; break }
            'System.Management.Automation.ParameterBindingException' { 'parameter-binding'; break }
            'System.Management.Automation.PSInvalidCastException' { 'invalid-cast'; break }
            'System.IO.IOException' { 'io'; break }
            'System.UnauthorizedAccessException' { 'access'; break }
            default { 'other' }
        }
        $line = if ($failureRecord) { [int]$failureRecord.InvocationInfo.ScriptLineNumber } else { 0 }
        $stage = if ($script:helperCalls -gt 0) { 'after-helper' } else { 'before-helper' }
        throw "Positive saved-intent fixture failed; helperCalls=$($script:helperCalls) serviceReads=$($script:serviceReads) type=$allowedType line=$line stage=$stage."
    }
    throw 'Expected behavioral RED: positive saved intent reached the pinned helper call.'
} finally {
    if (Test-Path -LiteralPath $fixtureRoot) {
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction Stop
    }
}
