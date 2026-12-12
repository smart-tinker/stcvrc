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
        $keyProperty = $owner.PSObject.Properties['owner_key']
        $identityProperty = $owner.PSObject.Properties['identity']
        $appDataRootProperty = $owner.PSObject.Properties['app_data_root']
        if ($null -eq $keyProperty -or $keyProperty.Value -isnot [string] -or
            $null -eq $identityProperty -or $null -eq $identityProperty.Value -or
            $null -eq $appDataRootProperty -or $appDataRootProperty.Value -isnot [string] -or
            [string]::IsNullOrWhiteSpace([string]$appDataRootProperty.Value)) {
            throw 'Idle service active owner is invalid.'
        }
        $windowsProperty = $identityProperty.Value.PSObject.Properties['Windows']
        if ($null -eq $windowsProperty -or $null -eq $windowsProperty.Value) { throw 'Idle service active owner is invalid.' }
        $sidProperty = $windowsProperty.Value.PSObject.Properties['sid']
        if ($null -eq $sidProperty -or $sidProperty.Value -isnot [string] -or
            [string]::IsNullOrWhiteSpace([string]$sidProperty.Value)) {
            throw 'Idle service active owner is invalid.'
        }
        $generationProperty = $owner.PSObject.Properties['generation']
        if ($null -ne $generationProperty) {
            $generation = $generationProperty.Value
            if (($generation -isnot [int]) -and ($generation -isnot [long]) -and ($generation -isnot [uint64])) {
                throw 'Idle service active owner is invalid.'
            }
            if (($generation -isnot [uint64]) -and [long]$generation -lt 0) {
                throw 'Idle service active owner is invalid.'
            }
        }
        $sessionTokenHashProperty = $owner.PSObject.Properties['session_token_hash']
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
        $intentProperty = $desiredState.Value.PSObject.Properties['core_should_be_running']
        if ($null -eq $intentProperty -or $intentProperty.Value -isnot [bool]) {
            throw 'Idle service saved intent is invalid.'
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
