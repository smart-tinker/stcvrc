function Get-CvrIdleServiceOwnerKey {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Sid)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Sid)))).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Read-CvrIdleServiceJsonState {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$LiteralPath)
    try {
        $encoding = [System.Text.UTF8Encoding]::new($false, $true)
        $json = [IO.File]::ReadAllText($LiteralPath, $encoding)
    } catch [IO.FileNotFoundException] {
        return [PSCustomObject]@{ Status='Missing'; Value=$null }
    } catch [IO.DirectoryNotFoundException] {
        return [PSCustomObject]@{ Status='Missing'; Value=$null }
    } catch {
        return [PSCustomObject]@{ Status='Unreadable'; Value=$null }
    }
    if ([string]::IsNullOrWhiteSpace($json)) { return [PSCustomObject]@{ Status='Invalid'; Value=$null } }
    try {
        $value = ConvertFrom-Json -InputObject $json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{ Status='Invalid'; Value=$null }
    }
    if ($null -eq $value -or $value -isnot [System.Management.Automation.PSCustomObject]) {
        return [PSCustomObject]@{ Status='Invalid'; Value=$null }
    }
    return [PSCustomObject]@{ Status='Ready'; Value=$value }
}

function Get-CvrIdleServiceExactProperty {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNull()][object]$Object,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Name
    )
    $matches = @($Object.PSObject.Properties | Where-Object { $_.Name -ceq $Name })
    if ($matches.Count -ne 1) { return $null }
    return $matches[0]
}

function Test-CvrIdleServiceU64 {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object]$Value)
    if ($Value -is [uint64]) { return $true }
    if (($Value -is [int]) -or ($Value -is [long])) { return ([long]$Value -ge 0) }
    return $false
}

function Assert-CvrIdleServiceWriterConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object]$Value)
    if ($Value -isnot [System.Management.Automation.PSCustomObject]) {
        throw 'Idle service saved intent is invalid.'
    }
    $directory = Get-CvrIdleServiceExactProperty -Object $Value -Name 'directory'
    $maxLogSize = Get-CvrIdleServiceExactProperty -Object $Value -Name 'max_log_size'
    $maxLogFiles = Get-CvrIdleServiceExactProperty -Object $Value -Name 'max_log_files'
    if ($null -eq $directory -or $directory.Value -isnot [string] -or
        $null -eq $maxLogSize -or -not (Test-CvrIdleServiceU64 -Value $maxLogSize.Value) -or
        $null -eq $maxLogFiles -or -not (Test-CvrIdleServiceU64 -Value $maxLogFiles.Value)) {
        throw 'Idle service saved intent is invalid.'
    }
}

function Assert-CvrIdleServiceClashConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object]$Value)
    if ($Value -isnot [System.Management.Automation.PSCustomObject]) {
        throw 'Idle service saved intent is invalid.'
    }
    $coreConfig = Get-CvrIdleServiceExactProperty -Object $Value -Name 'core_config'
    $logConfig = Get-CvrIdleServiceExactProperty -Object $Value -Name 'log_config'
    if ($null -eq $coreConfig -or $coreConfig.Value -isnot [System.Management.Automation.PSCustomObject] -or
        $null -eq $logConfig -or $logConfig.Value -isnot [System.Management.Automation.PSCustomObject]) {
        throw 'Idle service saved intent is invalid.'
    }
    foreach ($name in @('core_path','core_ipc_path','config_path','config_dir')) {
        $property = Get-CvrIdleServiceExactProperty -Object $coreConfig.Value -Name $name
        if ($null -eq $property -or $property.Value -isnot [string]) {
            throw 'Idle service saved intent is invalid.'
        }
    }
    Assert-CvrIdleServiceWriterConfig -Value $logConfig.Value
}

function Assert-CvrIdleServiceDesiredState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ServiceDataRoot,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ExpectedOwnerSid
    )
    $expectedOwnerKey = Get-CvrIdleServiceOwnerKey -Sid $ExpectedOwnerSid
    $activeOwnerState = Read-CvrIdleServiceJsonState -LiteralPath (Join-Path $ServiceDataRoot 'active-owner.json')
    if ($activeOwnerState.Status -ceq 'Unreadable') { throw 'Idle service active owner is unreadable.' }
    if ($activeOwnerState.Status -ceq 'Invalid') { throw 'Idle service active owner is invalid.' }

    $activeOwnerPresent = $activeOwnerState.Status -ceq 'Ready'
    if ($activeOwnerPresent) {
        $owner = $activeOwnerState.Value
        $keyProperty = Get-CvrIdleServiceExactProperty -Object $owner -Name 'owner_key'
        $identityProperty = Get-CvrIdleServiceExactProperty -Object $owner -Name 'identity'
        $appDataRootProperty = Get-CvrIdleServiceExactProperty -Object $owner -Name 'app_data_root'
        if ($null -eq $keyProperty -or $keyProperty.Value -isnot [string] -or
            $null -eq $identityProperty -or $identityProperty.Value -isnot [System.Management.Automation.PSCustomObject] -or
            $null -eq $appDataRootProperty -or $appDataRootProperty.Value -isnot [string]) {
            throw 'Idle service active owner is invalid.'
        }
        $identityProperties = @($identityProperty.Value.PSObject.Properties)
        if ($identityProperties.Count -ne 1 -or $identityProperties[0].Name -cne 'Windows') {
            throw 'Idle service active owner is invalid.'
        }
        $windowsProperty = Get-CvrIdleServiceExactProperty -Object $identityProperty.Value -Name 'Windows'
        if ($null -eq $windowsProperty -or $windowsProperty.Value -isnot [System.Management.Automation.PSCustomObject]) {
            throw 'Idle service active owner is invalid.'
        }
        $sidProperty = Get-CvrIdleServiceExactProperty -Object $windowsProperty.Value -Name 'sid'
        if ($null -eq $sidProperty -or $sidProperty.Value -isnot [string]) {
            throw 'Idle service active owner is invalid.'
        }
        $ownerGenerationProperty = Get-CvrIdleServiceExactProperty -Object $owner -Name 'generation'
        if ($null -ne $ownerGenerationProperty -and
            -not (Test-CvrIdleServiceU64 -Value $ownerGenerationProperty.Value)) {
            throw 'Idle service active owner is invalid.'
        }
        $sessionTokenHashProperty = Get-CvrIdleServiceExactProperty -Object $owner -Name 'session_token_hash'
        if ($null -ne $sessionTokenHashProperty -and $sessionTokenHashProperty.Value -isnot [string]) {
            throw 'Idle service active owner is invalid.'
        }
        if ([string]$keyProperty.Value -cne $expectedOwnerKey -or [string]$sidProperty.Value -cne $ExpectedOwnerSid) {
            throw 'Idle service active owner does not match the runner.'
        }
    }

    $desiredPath = Join-Path (Join-Path (Join-Path $ServiceDataRoot 'users') $expectedOwnerKey) 'desired-state.json'
    $desiredState = Read-CvrIdleServiceJsonState -LiteralPath $desiredPath
    if ($desiredState.Status -ceq 'Unreadable') { throw 'Idle service saved intent is unreadable.' }
    if ($desiredState.Status -ceq 'Invalid') { throw 'Idle service saved intent is invalid.' }
    if ($desiredState.Status -ceq 'Ready') {
        $intentProperty = Get-CvrIdleServiceExactProperty -Object $desiredState.Value -Name 'core_should_be_running'
        $generationProperty = Get-CvrIdleServiceExactProperty -Object $desiredState.Value -Name 'generation'
        $updatedAtProperty = Get-CvrIdleServiceExactProperty -Object $desiredState.Value -Name 'updated_at'
        if ($null -eq $intentProperty -or $intentProperty.Value -isnot [bool] -or
            $null -eq $generationProperty -or -not (Test-CvrIdleServiceU64 -Value $generationProperty.Value) -or
            $null -eq $updatedAtProperty -or -not (Test-CvrIdleServiceU64 -Value $updatedAtProperty.Value)) {
            throw 'Idle service saved intent is invalid.'
        }
        $lastClashConfigProperty = Get-CvrIdleServiceExactProperty -Object $desiredState.Value -Name 'last_clash_config'
        if ($null -ne $lastClashConfigProperty -and $null -ne $lastClashConfigProperty.Value) {
            Assert-CvrIdleServiceClashConfig -Value $lastClashConfigProperty.Value
        }
        $lastWriterConfigProperty = Get-CvrIdleServiceExactProperty -Object $desiredState.Value -Name 'last_writer_config'
        if ($null -ne $lastWriterConfigProperty -and $null -ne $lastWriterConfigProperty.Value) {
            Assert-CvrIdleServiceWriterConfig -Value $lastWriterConfigProperty.Value
        }
        if ([bool]$intentProperty.Value) { throw 'Idle service saved intent requests a running core.' }
    }
    return [PSCustomObject]@{ ActiveOwnerPresent=[bool]$activeOwnerPresent; CoreShouldBeRunning=$false }
}

function Invoke-CvrIdleServiceActionWithStateGuard {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ServiceDataRoot,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ExpectedOwnerSid,
        [Parameter(Mandatory=$true)][ValidateNotNull()][scriptblock]$Action
    )
    $null = Assert-CvrIdleServiceDesiredState -ServiceDataRoot $ServiceDataRoot -ExpectedOwnerSid $ExpectedOwnerSid
    $result = & $Action
    $null = Assert-CvrIdleServiceDesiredState -ServiceDataRoot $ServiceDataRoot -ExpectedOwnerSid $ExpectedOwnerSid
    return $result
}
