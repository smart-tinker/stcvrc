$ErrorActionPreference = 'Stop'
$statusType = 'System.ServiceProcess.ServiceControllerStatus' -as [type]
if ($null -eq $statusType) {
    foreach ($assemblyName in @('System.ServiceProcess', 'System.ServiceProcess.ServiceController')) {
        try { Add-Type -AssemblyName $assemblyName -ErrorAction Stop } catch { }
        $statusType = 'System.ServiceProcess.ServiceControllerStatus' -as [type]
        if ($null -ne $statusType) { break }
    }
}
if ($null -eq $statusType) { throw 'Synthetic idle-service test cannot load the service status type.' }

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
$targetRuntimePath = Join-Path $PSScriptRoot 'windows_idle_target_runtime.ps1'
$targetRuntimeTokens = $null
$targetRuntimeParseErrors = $null
$targetRuntimeAst = [System.Management.Automation.Language.Parser]::ParseFile($targetRuntimePath, [ref]$targetRuntimeTokens, [ref]$targetRuntimeParseErrors)
if ($targetRuntimeParseErrors.Count -gt 0 -or $null -eq $targetRuntimeAst) { throw 'Synthetic idle-service test cannot parse the staged runtime source in PowerShell 5.1.' }
$stagedInstallFunctions = @($targetRuntimeAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Install-CvrIdleService' }, $true))
if ($stagedInstallFunctions.Count -ne 1) { throw 'Synthetic idle-service test cannot find the staged install function.' }
$stagedGuardCalls = @($stagedInstallFunctions[0].FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-CvrIdleServiceActionWithStateGuard' }, $true))
$stagedJobCalls = @($stagedInstallFunctions[0].FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-CvrRuntimeJob' }, $true))
if ($stagedGuardCalls.Count -ne 1 -or $stagedJobCalls.Count -ne 1) { throw 'Synthetic idle-service test cannot verify the staged helper boundary and state guard.' }
. ([ScriptBlock]::Create($installFunctionText))
$stateHelperPath = Join-Path $PSScriptRoot 'windows_idle_service_state.ps1'
if (-not (Test-Path -LiteralPath $stateHelperPath -PathType Leaf)) { throw 'Synthetic idle-service state helper is missing.' }
. $stateHelperPath

function Assert-CvrFixtureJsonNumberLexemes {
    $factoryTypeName = 'System.Runtime.Serialization.Json.JsonReaderWriterFactory'
    if ($null -eq ($factoryTypeName -as [type])) {
        foreach ($assemblyName in @('System.Runtime.Serialization', 'System.Runtime.Serialization.Json')) {
            try { Add-Type -AssemblyName $assemblyName -ErrorAction Stop } catch { }
            if ($null -ne ($factoryTypeName -as [type])) { break }
        }
    }
    if ($null -eq ($factoryTypeName -as [type])) { throw 'Synthetic raw JSON number parser is unavailable.' }

    $examples = @(
        [PSCustomObject]@{ Field='generation'; Json='{"core_should_be_running":false,"generation":1.0,"updated_at":1}' }
        [PSCustomObject]@{ Field='max_log_size'; Json='{"core_should_be_running":false,"last_writer_config":{"directory":"synthetic-logs","max_log_size":1.0,"max_log_files":1},"generation":1,"updated_at":1}' }
        [PSCustomObject]@{ Field='max_log_size'; Json='{"core_should_be_running":false,"last_clash_config":{"core_config":{"core_path":"synthetic-core","core_ipc_path":"synthetic-ipc","config_path":"synthetic-config","config_dir":"synthetic-config-dir"},"log_config":{"directory":"synthetic-logs","max_log_size":1.0,"max_log_files":1}},"generation":1,"updated_at":1}' }
    )
    $encoding = [System.Text.UTF8Encoding]::new($false, $true)
    foreach ($example in $examples) {
        $bytes = $encoding.GetBytes($example.Json)
        $reader = $null
        try {
            $quotas = [System.Xml.XmlDictionaryReaderQuotas]::new()
            $quotas.MaxDepth = 32
            $quotas.MaxStringContentLength = 65536
            $quotas.MaxArrayLength = 4096
            $quotas.MaxBytesPerRead = 4096
            $quotas.MaxNameTableCharCount = 16384
            $reader = [System.Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader($bytes, 0, $bytes.Length, $encoding, $quotas, $null)
            $document = [System.Xml.XmlDocument]::new()
            $document.XmlResolver = $null
            $document.Load($reader)
        } catch {
            throw 'Synthetic raw JSON number token could not be parsed.'
        } finally {
            if ($null -ne $reader) { $reader.Close() }
        }
        $numberNodes = @($document.GetElementsByTagName($example.Field))
        if ($numberNodes.Count -ne 1) { throw 'Synthetic raw JSON number token was not found exactly once.' }
        $numberNode = $numberNodes[0]
        if ($numberNode.GetAttribute('type') -cne 'number' -or
            [string]$numberNode.InnerText -cne '1.0' -or
            (Test-CvrIdleServiceJsonU64NumberElement -Element $numberNode)) {
            throw 'Synthetic raw JSON number token type or lexeme was not preserved.'
        }
    }
    Write-Output 'PASS: raw desired and retained-writer u64 tokens are type=number and keep their exact lexemes.'
}

Assert-CvrFixtureJsonNumberLexemes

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
function New-CvrFixtureWriterConfig {
    return [ordered]@{ directory='synthetic-logs'; max_log_size=[long]32; max_log_files=[long]4 }
}
function New-CvrFixtureClashConfig {
    return [ordered]@{
        core_config=[ordered]@{ core_path='synthetic-core'; core_ipc_path='synthetic-ipc'; config_path='synthetic-config'; config_dir='synthetic-config-dir' }
        log_config=(New-CvrFixtureWriterConfig)
    }
}
function New-CvrFixtureDesiredDocument {
    return [ordered]@{
        core_should_be_running=$false
        last_clash_config=$null
        last_writer_config=$null
        generation=[long]1
        updated_at=[long]1
    }
}
function New-CvrFixtureOwnerDocument {
    param([string]$Sid)
    return [ordered]@{
        owner_key=(Get-CvrIdleServiceOwnerKey -Sid $Sid)
        identity=[ordered]@{ Windows=[ordered]@{ sid=$Sid } }
        app_data_root='synthetic-appdata'
        generation=[long]1
        session_token_hash=''
    }
}
function Write-CvrFixtureOwnerDocument {
    param([object]$Owner)
    [IO.File]::WriteAllText((Join-Path $script:serviceData 'active-owner.json'), (ConvertTo-Json -InputObject $Owner -Depth 16 -Compress), [System.Text.UTF8Encoding]::new($false))
}
function Write-CvrFixtureDesiredDocument {
    param([object]$Desired)
    $key = Get-CvrIdleServiceOwnerKey -Sid $script:fixtureSid
    $ownerDirectory = Join-Path (Join-Path $script:serviceData 'users') $key
    $null = New-Item -ItemType Directory -Path $ownerDirectory -Force
    [IO.File]::WriteAllText((Join-Path $ownerDirectory 'desired-state.json'), (ConvertTo-Json -InputObject $Desired -Depth 16 -Compress), [System.Text.UTF8Encoding]::new($false))
}
function Write-CvrFixtureDesiredRawJson {
    param(
        [Parameter(Mandatory=$true)][string]$Json,
        [Parameter(Mandatory=$true)][System.Text.Encoding]$Encoding
    )
    $key = Get-CvrIdleServiceOwnerKey -Sid $script:fixtureSid
    $ownerDirectory = Join-Path (Join-Path $script:serviceData 'users') $key
    $null = New-Item -ItemType Directory -Path $ownerDirectory -Force
    $stream = [IO.MemoryStream]::new()
    try {
        $preamble = $Encoding.GetPreamble()
        $jsonBytes = $Encoding.GetBytes($Json)
        $stream.Write($preamble, 0, $preamble.Length)
        $stream.Write($jsonBytes, 0, $jsonBytes.Length)
        [IO.File]::WriteAllBytes((Join-Path $ownerDirectory 'desired-state.json'), $stream.ToArray())
    } finally {
        $stream.Dispose()
    }
}
function Write-CvrFixtureDesiredState {
    param([bool]$ShouldRun)
    $desired = New-CvrFixtureDesiredDocument
    $desired['core_should_be_running'] = $ShouldRun
    Write-CvrFixtureDesiredDocument -Desired $desired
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
    if ($script:helperCalls -ne 0 -or $script:serviceReads -ne 1 -or $script:baselineCalls -ne 0 -or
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
    Assert-CvrFixtureBoundary -Case 'missing-files-default-false' -Failure $failure

    Reset-CvrFixtureState
    Write-CvrFixtureDesiredState -ShouldRun $true
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'ownerless-positive-intent' -ExpectedMessage 'Idle service saved intent requests a running core.' -Failure $failure

    Reset-CvrFixtureState
    $owner = New-CvrFixtureOwnerDocument -Sid $script:fixtureSid
    Write-CvrFixtureOwnerDocument -Owner $owner
    Write-CvrFixtureDesiredState -ShouldRun $true
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'matching-owner-positive-red-input' -ExpectedMessage 'Idle service saved intent requests a running core.' -Failure $failure

    Reset-CvrFixtureState
    $owner = New-CvrFixtureOwnerDocument -Sid $script:fixtureSid
    $owner.Remove('generation')
    $owner.Remove('session_token_hash')
    Write-CvrFixtureOwnerDocument -Owner $owner
    $desired = New-CvrFixtureDesiredDocument
    $desired.Remove('last_clash_config')
    $desired.Remove('last_writer_config')
    Write-CvrFixtureDesiredDocument -Desired $desired
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBoundary -Case 'explicit-false-with-defaulted-optional-fields' -Failure $failure

    Reset-CvrFixtureState
    $owner = New-CvrFixtureOwnerDocument -Sid $script:fixtureSid
    Write-CvrFixtureOwnerDocument -Owner $owner
    $desired = New-CvrFixtureDesiredDocument
    $desired['last_clash_config'] = New-CvrFixtureClashConfig
    $desired['last_writer_config'] = New-CvrFixtureWriterConfig
    Write-CvrFixtureDesiredDocument -Desired $desired
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBoundary -Case 'explicit-false-with-valid-config-objects' -Failure $failure

    Reset-CvrFixtureState
    $maxU64Json = '{"core_should_be_running":false,"last_clash_config":{"core_config":{"core_path":"synthetic-core","core_ipc_path":"synthetic-ipc","config_path":"synthetic-config","config_dir":"synthetic-config-dir"},"log_config":{"directory":"synthetic-logs","max_log_size":18446744073709551615,"max_log_files":18446744073709551615}},"last_writer_config":{"directory":"synthetic-logs","max_log_size":18446744073709551615,"max_log_files":18446744073709551615},"generation":18446744073709551615,"updated_at":18446744073709551615}'
    Write-CvrFixtureDesiredRawJson -Json $maxU64Json -Encoding ([System.Text.UTF8Encoding]::new($false, $true))
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBoundary -Case 'explicit-false-with-valid-retained-configs-at-u64-max' -Failure $failure

    $ownerNegativeCases = @(
        [PSCustomObject]@{ Name='owner-generation-wrong-type'; Mutate={ param($item) $item['generation']='1' } }
        [PSCustomObject]@{ Name='owner-token-wrong-type'; Mutate={ param($item) $item['session_token_hash']=[long]1 } }
        [PSCustomObject]@{ Name='owner-identity-extra-variant'; Mutate={ param($item) $item['identity']=[ordered]@{ Windows=[ordered]@{ sid=$script:fixtureSid }; Unix=[ordered]@{ uid=[long]1; gid=[long]1 } } } }
    )
    foreach ($case in $ownerNegativeCases) {
        Reset-CvrFixtureState
        $owner = New-CvrFixtureOwnerDocument -Sid $script:fixtureSid
        $mutate = $case.Mutate
        $null = & $mutate $owner
        Write-CvrFixtureOwnerDocument -Owner $owner
        Write-CvrFixtureDesiredState -ShouldRun $false
        $failure = Invoke-CvrFixtureInstall
        Assert-CvrFixtureBlocked -Case $case.Name -ExpectedMessage 'Idle service active owner is invalid.' -Failure $failure
    }

    Reset-CvrFixtureState
    $foreignOwner = New-CvrFixtureOwnerDocument -Sid 'S-1-5-21-1029384756-5647382910-6677889900-1002'
    Write-CvrFixtureOwnerDocument -Owner $foreignOwner
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'unknown-active-owner' -ExpectedMessage 'Idle service active owner does not match the runner.' -Failure $failure

    Reset-CvrFixtureState
    $null = New-Item -ItemType Directory -Path (Join-Path $script:serviceData 'active-owner.json')
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'unreadable-active-owner' -ExpectedMessage 'Idle service active owner is unreadable.' -Failure $failure

    $desiredNegativeCases = @(
        [PSCustomObject]@{ Name='desired-missing-core-boolean'; Mutate={ param($item) $item.Remove('core_should_be_running') } }
        [PSCustomObject]@{ Name='desired-core-boolean-wrong-type'; Mutate={ param($item) $item['core_should_be_running']='false' } }
        [PSCustomObject]@{ Name='desired-generation-missing'; Mutate={ param($item) $item.Remove('generation') } }
        [PSCustomObject]@{ Name='desired-generation-wrong-type'; Mutate={ param($item) $item['generation']='1' } }
        [PSCustomObject]@{ Name='desired-updated-at-missing'; Mutate={ param($item) $item.Remove('updated_at') } }
        [PSCustomObject]@{ Name='desired-updated-at-wrong-type'; Mutate={ param($item) $item['updated_at']='1' } }
        [PSCustomObject]@{ Name='desired-last-clash-scalar'; Mutate={ param($item) $item['last_clash_config']='invalid' } }
        [PSCustomObject]@{ Name='desired-last-writer-scalar'; Mutate={ param($item) $item['last_writer_config']=[long]1 } }
        [PSCustomObject]@{ Name='desired-clash-core-field-missing'; Mutate={ param($item) $config=New-CvrFixtureClashConfig; $core=$config['core_config']; $core.Remove('config_path'); $item['last_clash_config']=$config } }
        [PSCustomObject]@{ Name='desired-clash-writer-invalid'; Mutate={ param($item) $config=New-CvrFixtureClashConfig; $config['log_config']['max_log_size']='32'; $item['last_clash_config']=$config } }
        [PSCustomObject]@{ Name='desired-writer-field-missing'; Mutate={ param($item) $writer=New-CvrFixtureWriterConfig; $writer.Remove('max_log_files'); $item['last_writer_config']=$writer } }
        [PSCustomObject]@{ Name='desired-writer-field-wrong-type'; Mutate={ param($item) $writer=New-CvrFixtureWriterConfig; $writer['max_log_files']='4'; $item['last_writer_config']=$writer } }
    )
    foreach ($case in $desiredNegativeCases) {
        Reset-CvrFixtureState
        $desired = New-CvrFixtureDesiredDocument
        $mutate = $case.Mutate
        $null = & $mutate $desired
        Write-CvrFixtureDesiredDocument -Desired $desired
        $failure = Invoke-CvrFixtureInstall
        Assert-CvrFixtureBlocked -Case $case.Name -ExpectedMessage 'Idle service saved intent is invalid.' -Failure $failure
    }

    $rawDesiredNegativeCases = @(
        [PSCustomObject]@{ Name='desired-duplicate-core-intent'; Json='{"core_should_be_running":true,"core_should_be_running":false,"generation":1,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-escaped-duplicate-core-intent'; Json='{"core_should_be_running":false,"\u0063ore_should_be_running":true,"generation":1,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-root-array-single-object'; Json='[{"core_should_be_running":false,"generation":1,"updated_at":1}]' }
        [PSCustomObject]@{ Name='desired-escaped-generation-decimal-lexeme'; Json='{"core_should_be_running":false,"g\u0065neration":1.0,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-generation-over-u64'; Json='{"core_should_be_running":false,"generation":18446744073709551616,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-generation-fractional'; Json='{"core_should_be_running":false,"generation":1.5,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-generation-decimal-lexeme'; Json='{"core_should_be_running":false,"generation":1.0,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-generation-negative-zero-lexeme'; Json='{"core_should_be_running":false,"generation":-0,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-generation-exponent-lexeme'; Json='{"core_should_be_running":false,"generation":1e0,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-writer-u64-decimal-lexeme'; Json='{"core_should_be_running":false,"last_writer_config":{"directory":"synthetic-logs","max_log_size":1.0,"max_log_files":1},"generation":1,"updated_at":1}' }
        [PSCustomObject]@{ Name='desired-clash-writer-u64-decimal-lexeme'; Json='{"core_should_be_running":false,"last_clash_config":{"core_config":{"core_path":"synthetic-core","core_ipc_path":"synthetic-ipc","config_path":"synthetic-config","config_dir":"synthetic-config-dir"},"log_config":{"directory":"synthetic-logs","max_log_size":1.0,"max_log_files":1}},"generation":1,"updated_at":1}' }
    )
    foreach ($case in $rawDesiredNegativeCases) {
        Reset-CvrFixtureState
        Write-CvrFixtureDesiredRawJson -Json $case.Json -Encoding ([System.Text.UTF8Encoding]::new($false, $true))
        $failure = Invoke-CvrFixtureInstall
        Assert-CvrFixtureBlocked -Case $case.Name -ExpectedMessage 'Idle service saved intent is invalid.' -Failure $failure
    }

    Reset-CvrFixtureState
    $utf16Json = '{"core_should_be_running":false,"generation":1,"updated_at":1}'
    Write-CvrFixtureDesiredRawJson -Json $utf16Json -Encoding ([System.Text.Encoding]::Unicode)
    $failure = Invoke-CvrFixtureInstall
    Assert-CvrFixtureBlocked -Case 'desired-utf16-bom-is-invalid' -ExpectedMessage 'Idle service saved intent is invalid.' -Failure $failure

    Reset-CvrFixtureState
    $script:helperMode = 'write-positive'
    $failure = Invoke-CvrFixtureInstall
    if ($script:helperCalls -ne 1 -or $script:serviceReads -ne 1 -or $script:baselineCalls -ne 0 -or
        -not $failure -or $failure.Exception.Message -cne 'Idle service saved intent requests a running core.') {
        $line = if ($failure) { [int]$failure.InvocationInfo.ScriptLineNumber } else { 0 }
        throw "Synthetic post-helper-positive-intent failed; helperCalls=$($script:helperCalls) serviceReads=$($script:serviceReads) baselineCalls=$($script:baselineCalls) type=$(Get-CvrFixtureFailureType -Failure $failure) line=$line stage=post-helper."
    }

    . ([ScriptBlock]::Create([string]$stagedInstallFunctions[0].Extent.Text))
    $script:stagedInstallFixture = @{
        helperCalls = 0
        expectedRole = ''
        mode = 'semantic'
        generation = [long]1
        roles = [Collections.Generic.List[string]]::new()
        capturedIntent = $null
    }
    $script:stagedPriorApprovedInputs = [object[]]@([PSCustomObject]@{ path='synthetic-prior'; sha256=('b' * 64) })
    $script:approvedCoreHelperInputs = $script:stagedPriorApprovedInputs

    function Assert-CvrRuntimeMutationAllowed {}
    function Invoke-CvrRuntimeJob {
        [CmdletBinding()]
        param(
            [Parameter(Mandatory=$true)][string]$Role,
            [Parameter(Mandatory=$true)][string]$CorePath,
            [Parameter(Mandatory=$true)][string]$CoreSha256
        )
        $fixture = $script:stagedInstallFixture
        $fixture.helperCalls = [int]$fixture.helperCalls + 1
        $fixture.roles.Add($Role)
        $approved = @($script:approvedCoreHelperInputs)
        if ($Role -cne [string]$fixture.expectedRole -or $approved.Count -ne 1 -or
            [string]$approved[0].path -cne $CorePath -or
            [string]$approved[0].sha256 -cne $CoreSha256) {
            throw 'Synthetic staged service helper was not called with its approved core input.'
        }
        [IO.File]::WriteAllBytes($serviceCore, [IO.File]::ReadAllBytes($CorePath))
        if ($fixture.mode -ceq 'semantic') {
            $nextGeneration = ([long]$fixture.generation) + [long]1
            $fixture.generation = $nextGeneration
            $owner = New-CvrFixtureOwnerDocument -Sid $script:fixtureSid
            $owner['generation'] = $nextGeneration
            Write-CvrFixtureOwnerDocument -Owner $owner
            $desired = New-CvrFixtureDesiredDocument
            $desired['generation'] = $nextGeneration
            $desired['updated_at'] = $nextGeneration
            Write-CvrFixtureDesiredDocument -Desired $desired
        } elseif ($fixture.mode -ceq 'positive') {
            Write-CvrFixtureDesiredState -ShouldRun $true
        }
        return [PSCustomObject]@{ exitCode = 0 }
    }
    function Reset-CvrStagedInstallFixture {
        param([ValidateSet('semantic','positive')][string]$Mode)
        Reset-CvrFixtureState
        $owner = New-CvrFixtureOwnerDocument -Sid $script:fixtureSid
        Write-CvrFixtureOwnerDocument -Owner $owner
        Write-CvrFixtureDesiredState -ShouldRun $false
        $capturedIntent = Assert-CvrIdleServiceDesiredState -ServiceDataRoot $script:serviceData -ExpectedOwnerSid $script:fixtureSid
        $script:stagedInstallFixture.helperCalls = 0
        $script:stagedInstallFixture.expectedRole = ''
        $script:stagedInstallFixture.mode = $Mode
        $script:stagedInstallFixture.generation = [long]1
        $script:stagedInstallFixture.roles.Clear()
        $script:stagedInstallFixture.capturedIntent = $capturedIntent
        $script:approvedCoreHelperInputs = $script:stagedPriorApprovedInputs
        $script:idleTargetRuntime = [PSCustomObject]@{
            Context = [PSCustomObject]@{
                Capture = [PSCustomObject]@{
                    rollbackState = [PSCustomObject]@{
                        serviceIntent = $capturedIntent
                        observer = [PSCustomObject]@{ ownerSid = $script:fixtureSid }
                    }
                }
            }
        }
    }

    foreach ($version in @('2.5.10','2.5.8')) {
        Reset-CvrStagedInstallFixture -Mode 'semantic'
        $script:stagedInstallFixture.expectedRole = 'helper-' + $version + '-service'
        $installResult = $null
        $installFailure = $null
        try {
            $installResult = Install-CvrIdleService -Version $version -InstallDirectory $installDirectory -ProgramFilesEntry $programFilesEntry -CoreEntry $coreEntry -CoreShouldBeRunning $false
        } catch { $installFailure = $_ }
        $approvedInputsRestored = [object]::ReferenceEquals($script:approvedCoreHelperInputs, $script:stagedPriorApprovedInputs)
        $finalIntent = $null
        if (-not $installFailure) {
            $finalIntent = Assert-CvrIdleServiceDesiredState -ServiceDataRoot $script:serviceData -ExpectedOwnerSid $script:fixtureSid
        }
        if ($installFailure -or $script:stagedInstallFixture.helperCalls -ne 1 -or
            $script:stagedInstallFixture.roles.Count -ne 1 -or
            [string]$script:stagedInstallFixture.roles[0] -cne $script:stagedInstallFixture.expectedRole -or
            $script:serviceReads -ne 2 -or $script:baselineCalls -ne 1 -or
            $null -eq $installResult -or $installResult.CoreShouldBeRunning -isnot [bool] -or
            [bool]$installResult.CoreShouldBeRunning -or -not $approvedInputsRestored -or
            $null -eq $finalIntent -or [string]$finalIntent.ownerSid -cne $script:fixtureSid -or
            -not [bool]$finalIntent.activeOwnerPresent -or -not [bool]$finalIntent.desiredStatePresent -or
            [bool]$finalIntent.coreShouldBeRunning -or
            [string]$finalIntent.activeOwnerSha256 -ceq [string]$script:stagedInstallFixture.capturedIntent.activeOwnerSha256 -or
            [string]$finalIntent.desiredStateSha256 -ceq [string]$script:stagedInstallFixture.capturedIntent.desiredStateSha256) {
            $line = if ($installFailure) { [int]$installFailure.InvocationInfo.ScriptLineNumber } else { 0 }
            throw "Synthetic staged Install $version failed; helperCalls=$($script:stagedInstallFixture.helperCalls) serviceReads=$($script:serviceReads) baselineCalls=$($script:baselineCalls) type=$(Get-CvrFixtureFailureType -Failure $installFailure) line=$line."
        }
    }

    Reset-CvrStagedInstallFixture -Mode 'semantic'
    $script:stagedInstallFixture.expectedRole = 'helper-2.5.10-service'
    Write-CvrFixtureDesiredState -ShouldRun $true
    $beforeHelperFailure = $null
    try {
        $null = Install-CvrIdleService -Version '2.5.10' -InstallDirectory $installDirectory -ProgramFilesEntry $programFilesEntry -CoreEntry $coreEntry -CoreShouldBeRunning $false
    } catch { $beforeHelperFailure = $_ }
    if ($script:stagedInstallFixture.helperCalls -ne 0 -or $script:serviceReads -ne 1 -or
        $script:baselineCalls -ne 0 -or -not $beforeHelperFailure -or
        $beforeHelperFailure.Exception.Message -cne 'Idle service saved intent requests a running core.' -or
        -not [object]::ReferenceEquals($script:approvedCoreHelperInputs, $script:stagedPriorApprovedInputs)) {
        $line = if ($beforeHelperFailure) { [int]$beforeHelperFailure.InvocationInfo.ScriptLineNumber } else { 0 }
        throw "Synthetic staged Install pre-action intent refusal failed; helperCalls=$($script:stagedInstallFixture.helperCalls) serviceReads=$($script:serviceReads) baselineCalls=$($script:baselineCalls) type=$(Get-CvrFixtureFailureType -Failure $beforeHelperFailure) line=$line."
    }

    Reset-CvrStagedInstallFixture -Mode 'positive'
    $script:stagedInstallFixture.expectedRole = 'helper-2.5.10-service'
    $afterHelperFailure = $null
    try {
        $null = Install-CvrIdleService -Version '2.5.10' -InstallDirectory $installDirectory -ProgramFilesEntry $programFilesEntry -CoreEntry $coreEntry -CoreShouldBeRunning $false
    } catch { $afterHelperFailure = $_ }
    if ($script:stagedInstallFixture.helperCalls -ne 1 -or $script:serviceReads -ne 1 -or
        $script:baselineCalls -ne 0 -or -not $afterHelperFailure -or
        $afterHelperFailure.Exception.Message -cne 'Idle service saved intent requests a running core.' -or
        -not [object]::ReferenceEquals($script:approvedCoreHelperInputs, $script:stagedPriorApprovedInputs)) {
        $line = if ($afterHelperFailure) { [int]$afterHelperFailure.InvocationInfo.ScriptLineNumber } else { 0 }
        throw "Synthetic staged Install post-action intent refusal failed; helperCalls=$($script:stagedInstallFixture.helperCalls) serviceReads=$($script:serviceReads) baselineCalls=$($script:baselineCalls) type=$(Get-CvrFixtureFailureType -Failure $afterHelperFailure) line=$line."
    }
    Write-Output 'PASS: staged Install uses the captured service intent guard for both pinned versions, permits false-to-false semantic updates, and refuses positive intent before and after the helper.'
    Write-Output 'PASS: pinned idle schema uses strict UTF-8, rejects ambiguous fields, validates exact u64 bounds, preserves valid false configs, and refuses positive intent before and after the helper boundary.'
} finally {
    if (Test-Path -LiteralPath $fixtureRoot) {
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction Stop
    }
}
