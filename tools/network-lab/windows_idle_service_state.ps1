function Get-CvrIdleServiceOwnerKey {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Sid)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Sid)))).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Get-CvrIdleServiceBytesSha256 {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Test-CvrIdleServiceJsonU64NumberElement {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateNotNull()][System.Xml.XmlElement]$Element)
    if ($Element.GetAttribute('type') -cne 'number') { return $false }
    $lexeme = [string]$Element.InnerText
    if ($lexeme.Length -eq 0 -or $lexeme.Length -gt 20) { return $false }
    if ($lexeme.Length -gt 1 -and $lexeme[0] -eq [char]'0') { return $false }
    foreach ($character in $lexeme.ToCharArray()) {
        $digit = [int]$character
        if ($digit -lt 48 -or $digit -gt 57) { return $false }
    }
    if ($lexeme.Length -lt 20) { return $true }
    return ([string]::CompareOrdinal($lexeme, '18446744073709551615') -le 0)
}

function Test-CvrIdleServiceJsonSchemaPreflight {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNull()][System.Xml.XmlDocument]$Document,
        [Parameter(Mandatory=$true)][ValidateSet('ActiveOwner','DesiredState')][string]$StateKind
    )
    $schemaNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($name in @(
        'core_should_be_running','last_clash_config','last_writer_config','generation','updated_at',
        'owner_key','identity','app_data_root','session_token_hash','Windows','Unix','sid','uid','gid',
        'core_config','log_config','core_path','core_ipc_path','config_path','config_dir',
        'directory','max_log_size','max_log_files'
    )) {
        $null = $schemaNames.Add($name)
    }
    if ($null -eq $Document.DocumentElement -or $Document.DocumentElement.GetAttribute('type') -cne 'object') { return $false }
    $pending = [System.Collections.Generic.Stack[System.Xml.XmlElement]]::new()
    $pending.Push($Document.DocumentElement)
    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        if ($node.GetAttribute('type') -ceq 'object') {
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $isDocumentRoot = $node.ParentNode -is [System.Xml.XmlDocument]
            $isWriterConfig = $false
            if ($StateKind -ceq 'DesiredState') {
                $isWriterConfig = ($node.LocalName -ceq 'last_writer_config' -and
                $node.ParentNode -is [System.Xml.XmlElement] -and
                $node.ParentNode.ParentNode -is [System.Xml.XmlDocument]) -or
                    ($node.LocalName -ceq 'log_config' -and
                        $node.ParentNode -is [System.Xml.XmlElement] -and
                        $node.ParentNode.LocalName -ceq 'last_clash_config' -and
                        $node.ParentNode.ParentNode -is [System.Xml.XmlElement] -and
                        $node.ParentNode.ParentNode.ParentNode -is [System.Xml.XmlDocument])
            }
            foreach ($child in $node.ChildNodes) {
                if ($child -isnot [System.Xml.XmlElement]) { continue }
                if ($child.NamespaceURI.Length -gt 0) { return $false }
                $name = $child.LocalName
                if ($schemaNames.Contains($name) -and -not $seen.Add($name)) { return $false }
                $isRootU64 = $isDocumentRoot -and
                    ($name -ceq 'generation' -or ($StateKind -ceq 'DesiredState' -and $name -ceq 'updated_at'))
                $isWriterU64 = $isWriterConfig -and ($name -ceq 'max_log_size' -or $name -ceq 'max_log_files')
                if (($isRootU64 -or $isWriterU64) -and
                    -not (Test-CvrIdleServiceJsonU64NumberElement -Element $child)) {
                    return $false
                }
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
    param(
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$LiteralPath,
        [Parameter(Mandatory=$true)][ValidateSet('ActiveOwner','DesiredState')][string]$StateKind
    )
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
        if (-not (Test-CvrIdleServiceJsonSchemaPreflight -Document $document -StateKind $StateKind)) {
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
    return [PSCustomObject]@{ Status='Ready'; Value=$value; Sha256=(Get-CvrIdleServiceBytesSha256 -Bytes $bytes) }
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
    $activeOwnerState = Read-CvrIdleServiceJsonState -LiteralPath (Join-Path $ServiceDataRoot 'active-owner.json') -StateKind 'ActiveOwner'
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
    $desiredState = Read-CvrIdleServiceJsonState -LiteralPath $desiredPath -StateKind 'DesiredState'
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
    $desiredStatePresent = $desiredState.Status -ceq 'Ready'
    $activeOwnerSha256 = if ($activeOwnerPresent) { [string]$activeOwnerState.Sha256 } else { $null }
    $desiredStateSha256 = if ($desiredStatePresent) { [string]$desiredState.Sha256 } else { $null }
    return [PSCustomObject]@{
        ownerSid = $ExpectedOwnerSid
        activeOwnerPresent = [bool]$activeOwnerPresent
        desiredStatePresent = [bool]$desiredStatePresent
        coreShouldBeRunning = [bool]$false
        activeOwnerSha256 = $activeOwnerSha256
        desiredStateSha256 = $desiredStateSha256
    }
}

function Assert-CvrIdleServiceIntentSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][object]$Intent,
        [Parameter(Mandatory=$true)][ValidatePattern('^S-\d(-\d+)+$')][string]$ExpectedOwnerSid
    )
    $expectedNames = @('ownerSid','activeOwnerPresent','desiredStatePresent','coreShouldBeRunning','activeOwnerSha256','desiredStateSha256')
    if ($Intent -isnot [System.Management.Automation.PSCustomObject] -or @($Intent.PSObject.Properties).Count -ne $expectedNames.Count) {
        throw 'Idle service captured intent is invalid.'
    }
    foreach ($name in $expectedNames) {
        if ($null -eq (Get-CvrIdleServiceExactProperty -Object $Intent -Name $name)) { throw 'Idle service captured intent is invalid.' }
    }
    if ([string]$Intent.ownerSid -cne $ExpectedOwnerSid -or $Intent.activeOwnerPresent -isnot [bool] -or
        $Intent.desiredStatePresent -isnot [bool] -or $Intent.coreShouldBeRunning -isnot [bool] -or [bool]$Intent.coreShouldBeRunning) {
        throw 'Idle service captured intent is invalid.'
    }
    if (($Intent.activeOwnerPresent -and [string]$Intent.activeOwnerSha256 -notmatch '^[0-9a-f]{64}$') -or
        (-not $Intent.activeOwnerPresent -and $null -ne $Intent.activeOwnerSha256) -or
        ($Intent.desiredStatePresent -and [string]$Intent.desiredStateSha256 -notmatch '^[0-9a-f]{64}$') -or
        (-not $Intent.desiredStatePresent -and $null -ne $Intent.desiredStateSha256)) {
        throw 'Idle service captured intent is invalid.'
    }
    return $Intent
}

function Assert-CvrIdleServiceIntentMatchesCapture {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ServiceDataRoot,
        [Parameter(Mandatory=$true)][ValidatePattern('^S-\d(-\d+)+$')][string]$ExpectedOwnerSid,
        [Parameter(Mandatory=$true)][object]$CapturedIntent,
        [Parameter(Mandatory=$true)][ValidateSet('Exact','Semantic')][string]$Mode
    )
    $null = Assert-CvrIdleServiceIntentSnapshot -Intent $CapturedIntent -ExpectedOwnerSid $ExpectedOwnerSid
    $observed = Assert-CvrIdleServiceDesiredState -ServiceDataRoot $ServiceDataRoot -ExpectedOwnerSid $ExpectedOwnerSid
    if ([string]$observed.ownerSid -cne [string]$CapturedIntent.ownerSid -or [bool]$observed.activeOwnerPresent -cne [bool]$CapturedIntent.activeOwnerPresent) {
        throw 'Idle service owner changed since Capture.'
    }
    if ([bool]$observed.desiredStatePresent -cne [bool]$CapturedIntent.desiredStatePresent -or [bool]$observed.coreShouldBeRunning -cne [bool]$CapturedIntent.coreShouldBeRunning) {
        throw 'Idle service desired state changed since Capture.'
    }
    if ($Mode -ceq 'Exact') {
        if ([string]$observed.activeOwnerSha256 -cne [string]$CapturedIntent.activeOwnerSha256) { throw 'Idle service owner changed since Capture.' }
        if ([string]$observed.desiredStateSha256 -cne [string]$CapturedIntent.desiredStateSha256) { throw 'Idle service desired state changed since Capture.' }
    }
    return $observed
}

function Invoke-CvrIdleServiceActionWithStateGuard {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ServiceDataRoot,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ExpectedOwnerSid,
        [object]$CapturedIntent,
        [Parameter(Mandatory=$true)][ValidateNotNull()][scriptblock]$Action
    )
    if ($PSBoundParameters.ContainsKey('CapturedIntent')) {
        $null = Assert-CvrIdleServiceIntentMatchesCapture -ServiceDataRoot $ServiceDataRoot -ExpectedOwnerSid $ExpectedOwnerSid -CapturedIntent $CapturedIntent -Mode Semantic
    } else {
        $null = Assert-CvrIdleServiceDesiredState -ServiceDataRoot $ServiceDataRoot -ExpectedOwnerSid $ExpectedOwnerSid
    }
    $result = & $Action
    if ($PSBoundParameters.ContainsKey('CapturedIntent')) {
        $null = Assert-CvrIdleServiceIntentMatchesCapture -ServiceDataRoot $ServiceDataRoot -ExpectedOwnerSid $ExpectedOwnerSid -CapturedIntent $CapturedIntent -Mode Semantic
    } else {
        $null = Assert-CvrIdleServiceDesiredState -ServiceDataRoot $ServiceDataRoot -ExpectedOwnerSid $ExpectedOwnerSid
    }
    return $result
}
