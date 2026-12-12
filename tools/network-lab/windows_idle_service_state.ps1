function Get-CvrIdleServiceOwnerKey {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Sid)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Sid)))).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Test-CvrIdleServiceJsonSchemaPropertyDuplicates {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateNotNull()][System.Xml.XmlDocument]$Document)
    $schemaNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($name in @(
        'core_should_be_running','last_clash_config','last_writer_config','generation','updated_at',
        'owner_key','identity','app_data_root','session_token_hash','Windows','Unix','sid','uid','gid',
        'core_config','log_config','core_path','core_ipc_path','config_path','config_dir',
        'directory','max_log_size','max_log_files'
    )) {
        $null = $schemaNames.Add($name)
    }
    if ($null -eq $Document.DocumentElement) { return $false }
    $pending = [System.Collections.Generic.Stack[System.Xml.XmlElement]]::new()
    $pending.Push($Document.DocumentElement)
    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        if ($node.GetAttribute('type') -ceq 'object') {
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($child in $node.ChildNodes) {
                if ($child -isnot [System.Xml.XmlElement]) { continue }
                $name = $child.LocalName
                if ($schemaNames.Contains($name) -and -not $seen.Add($name)) { return $false }
            }
        }
        foreach ($child in $node.ChildNodes) {
            if ($child -is [System.Xml.XmlElement]) { $pending.Push($child) }
        }
    }
    return $true
}

function Read-CvrIdleServiceJsonState {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$LiteralPath)
    $maximumBytes = 262144
    try {
        $fileInfo = [IO.FileInfo]::new($LiteralPath)
        if ($fileInfo.Length -gt $maximumBytes) { return [PSCustomObject]@{ Status='Invalid'; Value=$null } }
        $bytes = [IO.File]::ReadAllBytes($LiteralPath)
    } catch [IO.FileNotFoundException] {
        return [PSCustomObject]@{ Status='Missing'; Value=$null }
    } catch [IO.DirectoryNotFoundException] {
        return [PSCustomObject]@{ Status='Missing'; Value=$null }
    } catch {
        return [PSCustomObject]@{ Status='Unreadable'; Value=$null }
    }
    if ($bytes.Length -eq 0 -or $bytes.Length -gt $maximumBytes) {
        return [PSCustomObject]@{ Status='Invalid'; Value=$null }
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        return [PSCustomObject]@{ Status='Invalid'; Value=$null }
    }
    try {
        $encoding = [System.Text.UTF8Encoding]::new($false, $true)
        $json = $encoding.GetString($bytes)
    } catch {
        return [PSCustomObject]@{ Status='Invalid'; Value=$null }
    }
    if ([string]::IsNullOrWhiteSpace($json)) { return [PSCustomObject]@{ Status='Invalid'; Value=$null } }

    $factoryTypeName = 'System.Runtime.Serialization.Json.JsonReaderWriterFactory'
    if ($null -eq ($factoryTypeName -as [type])) {
        foreach ($assemblyName in @('System.Runtime.Serialization', 'System.Runtime.Serialization.Json')) {
            try { Add-Type -AssemblyName $assemblyName -ErrorAction Stop } catch { }
            if ($null -ne ($factoryTypeName -as [type])) { break }
        }
    }
    if ($null -eq ($factoryTypeName -as [type])) { return [PSCustomObject]@{ Status='Invalid'; Value=$null } }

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
        if (-not (Test-CvrIdleServiceJsonSchemaPropertyDuplicates -Document $document)) {
            return [PSCustomObject]@{ Status='Invalid'; Value=$null }
        }
    } catch {
        return [PSCustomObject]@{ Status='Invalid'; Value=$null }
    } finally {
        if ($null -ne $reader) { $reader.Close() }
    }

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
    param([Parameter(Mandatory=$true)][AllowNull()][object]$Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [uint64]) { return $true }
    if (($Value -is [int]) -or ($Value -is [long])) { return ([long]$Value -ge 0) }

    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    if ($Value -is [decimal]) {
        $number = [decimal]$Value
    } elseif ($Value.GetType().FullName -ceq 'System.Numerics.BigInteger') {
        $number = [decimal]::Zero
        $numberText = $Value.ToString($invariant)
        if (-not [decimal]::TryParse($numberText, [System.Globalization.NumberStyles]::Integer, $invariant, [ref]$number)) {
            return $false
        }
    } else {
        return $false
    }
    $maximum = [decimal]::Parse('18446744073709551615', $invariant)
    return ($number -ge [decimal]::Zero -and $number -le $maximum -and [decimal]::Truncate($number) -eq $number)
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
