[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('Probe','Library')][string]$Mode,
    [Parameter(Mandatory = $true)][string]$ExpectedStageRoot,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPackageManifestSha256,
    [string]$RequestPath = ''
)

$ErrorActionPreference = 'Stop'
$script:cvrRuntimeProbeOpenHandles = [Collections.Generic.List[IO.FileStream]]::new()
$script:cvrRuntimeProbeTargetHandles = @{}
$script:cvrRuntimeProbeStageBinding = $null
$script:cvrRuntimeProbeResult = $null
$script:cvrRuntimeProbeExitCode = 1
$script:cvrRuntimeProbeHttpPhase = 'not-started'

function Stop-CvrRuntimeProbe([string]$Reason) {
    throw [InvalidOperationException]::new('CVR_RUNTIME_PROBE:' + $Reason)
}

function Get-CvrRuntimeProbeSha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Assert-CvrRuntimeProbeDeadline {
    param(
        [Parameter(Mandatory = $true)][DateTime]$Deadline,
        [Parameter(Mandatory = $true)][Threading.CancellationTokenSource]$Cancellation
    )
    if ([DateTime]::UtcNow -ge $Deadline) {
        $Cancellation.Cancel()
        Stop-CvrRuntimeProbe 'http-timeout'
    }
}

function Wait-CvrRuntimeProbeTask {
    param(
        [Parameter(Mandatory = $true)][Threading.Tasks.Task]$Task,
        [Parameter(Mandatory = $true)][DateTime]$Deadline,
        [Parameter(Mandatory = $true)][Threading.CancellationTokenSource]$Cancellation
    )
    Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
    while (-not $Task.IsCompleted) {
        $remaining = ($Deadline - [DateTime]::UtcNow).TotalMilliseconds
        if ($remaining -le 0) {
            $Cancellation.Cancel()
            Stop-CvrRuntimeProbe 'http-timeout'
        }
        $waitMilliseconds = [int][Math]::Floor($remaining)
        if ($waitMilliseconds -gt 0) {
            try {
                $completed = $Task.Wait($waitMilliseconds)
            } catch {
                Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
                throw
            }
            if (-not $completed) {
                Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
                continue
            }
        } else {
            [Threading.Thread]::Yield() | Out-Null
        }
        Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
    }
    Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
    try {
        $taskResult = $Task.GetAwaiter().GetResult()
    } catch {
        Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
        throw
    }
    Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
    return $taskResult
}

function New-CvrRuntimeProbeHttpSuccess {
    param(
        [Parameter(Mandatory = $true)][object]$Probe,
        [Parameter(Mandatory = $true)][int]$CoreProcessId,
        [Parameter(Mandatory = $true)][string]$BodySha256,
        [Parameter(Mandatory = $true)][DateTime]$Deadline
    )
    if ([DateTime]::UtcNow -ge $Deadline) { Stop-CvrRuntimeProbe 'http-timeout' }
    $success = [PSCustomObject]@{
        Protocol = [string]$Probe.protocol
        Passed = [bool]$true
        ObservedAtUtcMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        ProcessId = $CoreProcessId
        ResponseSha256 = $BodySha256
        Route = 'explicit-core-proxy'
    }
    if ([DateTime]::UtcNow -ge $Deadline) { Stop-CvrRuntimeProbe 'http-timeout' }
    return $success
}

function Assert-CvrRuntimeProbeProtectedItem {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$Directory,
        [Parameter(Mandatory = $true)][string]$FailureReason
    )
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ((([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
            [bool]$item.PSIsContainer -ne [bool]$Directory) {
            Stop-CvrRuntimeProbe $FailureReason
        }
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        if (-not $owner -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $owner.Value -or
            -not $acl.AreAccessRulesProtected) {
            Stop-CvrRuntimeProbe $FailureReason
        }
        $expectedSids = @{}
        $expectedSids[$owner.Value] = $true
        $expectedSids['S-1-5-18'] = $true
        $expectedSids['S-1-5-32-544'] = $true
        $rules = @($acl.Access)
        if ($rules.Count -ne $expectedSids.Count) { Stop-CvrRuntimeProbe $FailureReason }
        $expectedInheritance = if ($Directory) { 3 } else { 0 }
        $seenSids = @{}
        foreach ($rule in $rules) {
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if (-not $expectedSids.ContainsKey($sid) -or $seenSids.ContainsKey($sid) -or
                $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                $rule.IsInherited -or
                [int]$rule.FileSystemRights -ne [int][Security.AccessControl.FileSystemRights]::FullControl -or
                [int]$rule.InheritanceFlags -ne $expectedInheritance -or
                [int]$rule.PropagationFlags -ne 0) {
                Stop-CvrRuntimeProbe $FailureReason
            }
            $seenSids[$sid] = $true
        }
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe $FailureReason
    }
}

function Read-CvrRuntimeProbeLockedFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][long]$MaximumBytes,
        [Parameter(Mandatory = $true)][string]$FailureReason
    )
    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $MaximumBytes) {
            $stream.Dispose()
            Stop-CvrRuntimeProbe $FailureReason
        }
        $null = $script:cvrRuntimeProbeOpenHandles.Add($stream)
        $memory = [IO.MemoryStream]::new()
        try {
            $stream.CopyTo($memory)
            return ,([byte[]]$memory.ToArray())
        } finally {
            $memory.Dispose()
        }
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe $FailureReason
    }
}

function Get-CvrRuntimeProbeManifestSha {
    param([Parameter(Mandatory = $true)][object]$Manifest,[Parameter(Mandatory = $true)][string]$RelativePath)
    $manifestEntries = @($Manifest.files | Where-Object { [string]$_.path -ceq $RelativePath })
    if ($manifestEntries.Count -ne 1 -or [string]$manifestEntries[0].sha256 -cnotmatch '^[0-9a-f]{64}$') {
        Stop-CvrRuntimeProbe 'stage-binding'
    }
    return [string]$manifestEntries[0].sha256
}

function Get-CvrRuntimeProbeFileSha {
    param([Parameter(Mandatory = $true)][string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if ($script:cvrRuntimeProbeTargetHandles.ContainsKey($full)) {
        $stream = [IO.FileStream]$script:cvrRuntimeProbeTargetHandles[$full]
    } else {
        try {
            $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            $script:cvrRuntimeProbeTargetHandles[$full] = $stream
        } catch {
            Stop-CvrRuntimeProbe 'process-identity'
        }
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $stream.Position = 0
        $value = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant()
        $stream.Position = 0
        return $value
    } catch {
        Stop-CvrRuntimeProbe 'process-identity'
    } finally {
        $sha.Dispose()
    }
}

function Get-CvrRuntimeProbeAclSha {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $sddl = [string](Get-Acl -LiteralPath $Path -ErrorAction Stop).Sddl
        return Get-CvrRuntimeProbeSha256 -Bytes ([Text.UTF8Encoding]::new($false, $true).GetBytes($sddl))
    } catch {
        Stop-CvrRuntimeProbe 'process-identity'
    }
}

function Get-CvrRuntimeProbeOwnerProcessState {
    param([Parameter(Mandatory)][object]$ProcessRecord)
    $process = $null
    try {
        $processId = [int]$ProcessRecord.ProcessId
        if ($processId -le 0) { return 'unknown' }
        try { $process = [Diagnostics.Process]::GetProcessById($processId) }
        catch {
            if ($_.Exception.GetBaseException() -is [ArgumentException]) { return 'absent' }
            return 'unknown'
        }
        if ($process.HasExited) { return 'exited' }
        if ($ProcessRecord.CreationDate -isnot [DateTime]) { return 'unknown' }
        $delta = ($process.StartTime.ToUniversalTime() - $ProcessRecord.CreationDate.ToUniversalTime()).Duration()
        if ($process.HasExited) { return 'exited' }
        if ($delta.TotalMilliseconds -le 1000) { return 'time-close' }
        return 'time-different'
    } catch { return 'unknown' }
    finally { if ($process) { $process.Dispose() } }
}

function Get-CvrRuntimeProbeOwnerSid {
    param([Parameter(Mandatory = $true)][object]$ProcessRecord, [switch]$IdentityTrace)
    try {
        $owner = Invoke-CimMethod -InputObject $ProcessRecord -MethodName GetOwnerSid -ErrorAction Stop
        if (-not $owner -or [int]$owner.ReturnValue -ne 0 -or [string]$owner.Sid -notmatch '^S-\d(-\d+)+$') {
            Stop-CvrRuntimeProbe 'process-identity'
        }
        return [string]$owner.Sid
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        if ($IdentityTrace) {
            $ownerError = $_
            Write-CvrRuntimeIdentityDiagnostic -Stage 'owner-cim' -ErrorRecord $ownerError
            $exception = $ownerError.Exception
            for ($i = 0; $exception -and $i -lt 5; $i++) {
                if ($exception.GetType().FullName -ceq 'Microsoft.Management.Infrastructure.CimException') {
                    if ([int]$exception.NativeErrorCode -eq 6) {
                        $state = Get-CvrRuntimeProbeOwnerProcessState -ProcessRecord $ProcessRecord
                        Write-Host ('STCVRC_HOST_OWNER_NOT_FOUND processAfterFailure={0}' -f $state)
                    }
                    break
                }
                $exception = $exception.InnerException
            }
        }
        Stop-CvrRuntimeProbe 'process-identity'
    }
}

function Assert-CvrRuntimeProbeNoReparsePath {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $current = [IO.Path]::GetFullPath($Path)
        while (-not [string]::IsNullOrEmpty($current)) {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ((([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
                Stop-CvrRuntimeProbe 'process-identity'
            }
            $parent = [IO.Path]::GetDirectoryName($current)
            if ([string]::IsNullOrEmpty($parent) -or $parent -ieq $current) { break }
            $current = $parent
        }
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe 'process-identity'
    }
}

function Write-CvrRuntimeIdentityDiagnostic {
    param(
        [Parameter(Mandatory)][ValidateSet('host-snapshot','host-owner','host-acl','host-probe','input','query','image','reparse','owner','owner-cim','sha','acl','result')][string]$Stage,
        [Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord
    )
    try {
        $category = 'other'
        $status = 'unknown'
        $nativeCode = 'unknown'
        $hresult = 'unknown'
        $exception = $ErrorRecord.Exception
        for ($i = 0; $exception -and $i -lt 5; $i++) {
            if ($exception.GetType().FullName -ceq 'Microsoft.Management.Infrastructure.CimException') {
                $category = 'cim'
                if ($exception.PSObject.Properties['NativeErrorCode']) {
                    $codes = @{ '1'='Failed'; '2'='AccessDenied'; '3'='InvalidNamespace'; '4'='InvalidParameter'; '5'='InvalidClass'; '6'='NotFound'; '7'='NotSupported'; '17'='MethodNotFound'; '27'='ServerLimitsExceeded'; '28'='ServerShuttingDown' }
                    # NativeErrorCode may be an enum; compare its numeric value, never its text.
                    try { $candidate = ([int]$exception.NativeErrorCode).ToString([Globalization.CultureInfo]::InvariantCulture) } catch { $candidate = 'unknown' }
                    if ($codes.ContainsKey($candidate)) { $nativeCode = $candidate; $status = $codes[$candidate] }
                }
            } elseif ($category -eq 'other' -and $exception -is [UnauthorizedAccessException]) {
                $category = 'access'
            } elseif ($category -eq 'other' -and $exception.Message -ceq 'CVR_RUNTIME_PROBE:process-identity') {
                $category = 'probe'
            }
            $hex = $exception.HResult.ToString('X8')
            if ($hex -cin @('80041003','80041002','8004100E','80041010','80041017','80070005','80131500')) { $hresult = $hex }
            $exception = $exception.InnerException
        }
        Write-Host ('STCVRC_HOST_IDENTITY_DIAGNOSTIC stage={0} category={1} status={2} nativeCode={3} hresult={4}' -f $Stage,$category,$status,$nativeCode,$hresult)
    } catch { Write-Host ('STCVRC_HOST_IDENTITY_DIAGNOSTIC stage={0} category=other status=unknown nativeCode=unknown hresult=unknown' -f $Stage) }
}

function Get-CvrRuntimeProbeImageEvidence {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory)][string]$ExpectedName,
        [Parameter(Mandatory)][string]$CanonicalPath
    )
    $countMatches = $Rows.Count -eq 1
    $nameMatches = $countMatches -and [string]$Rows[0].Name -ceq $ExpectedName
    $pathPresent = $countMatches -and -not [string]::IsNullOrEmpty([string]$Rows[0].ExecutablePath)
    $pathChecked = $nameMatches -and $pathPresent
    $pathMatches = $pathChecked -and [IO.Path]::GetFullPath([string]$Rows[0].ExecutablePath) -ieq $CanonicalPath
    return [PSCustomObject]@{
        Valid=[bool]($countMatches -and $nameMatches -and $pathPresent -and $pathMatches)
        CountMatches=[bool]$countMatches; NameMatches=[bool]$nameMatches
        PathPresent=[bool]$pathPresent; PathChecked=[bool]$pathChecked; PathMatches=[bool]$pathMatches
    }
}

function Get-CvrRuntimeProbeSnapshotTuple {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [object]$FirstCreationUtc,
        [object]$NativeProcess,
        [int]$ExpectedProcessId
    )
    $count = if ($Rows.Count -eq 0) { 'zero' } elseif ($Rows.Count -eq 1) { 'one' } else { 'many' }
    $path = 'unknown'
    $creation = 'unknown'
    $jobRoot = 'unknown'
    if ($Rows.Count -eq 1) {
        $path = if ([string]::IsNullOrEmpty([string]$Rows[0].ExecutablePath)) { 'absent' } else { 'present' }
        if ($FirstCreationUtc -is [DateTime] -and $Rows[0].CreationDate -is [DateTime]) {
            $creation = if ($FirstCreationUtc.ToUniversalTime().Ticks -eq $Rows[0].CreationDate.ToUniversalTime().Ticks) { 'same' } else { 'different' }
        }
    }
    if ($null -ne $NativeProcess -and $ExpectedProcessId -gt 0) {
        try {
            $snapshot = Get-CvrNativeJobProcessIdSnapshot -NativeProcess $NativeProcess
            if ([uint64]$snapshot.RootProcessId -eq [uint64]$ExpectedProcessId) {
                if ($snapshot.RootExited) { $jobRoot = 'exited' }
                elseif ($snapshot.Complete -and $snapshot.Stable -and @($snapshot.ProcessIds) -contains [uint64]$ExpectedProcessId) { $jobRoot = 'alive' }
            }
        } catch { $jobRoot = 'unknown' }
    }
    return [PSCustomObject]@{ Count=$count; Path=$path; Creation=$creation; JobRoot=$jobRoot }
}

function Assert-CvrRuntimeProbeProcess {
    param(
        [Parameter(Mandatory = $true)][object]$Expected,
        [Parameter(Mandatory = $true)][string]$CanonicalPath,
        [Parameter(Mandatory = $true)][string]$ExpectedOwnerSid,
        [switch]$IdentityTrace,
        [object]$DiagnosticFirstCreationUtc,
        [object]$DiagnosticJob
    )
    $identityStage = 'input'
    $queryError = $null
    try {
        if (($Expected.processId -isnot [int] -and $Expected.processId -isnot [long]) -or
            [long]$Expected.processId -le 0 -or
            [string]$Expected.imagePath -cne $CanonicalPath -or
            [string]$Expected.imageName -cne [IO.Path]::GetFileName($CanonicalPath) -or
            [string]$Expected.imageName -cnotmatch '^[A-Za-z0-9_. -]{1,120}\.exe$' -or
            [string]$Expected.sha256 -cnotmatch '^[0-9a-f]{64}$' -or
            [string]$Expected.aclSha256 -cnotmatch '^[0-9a-f]{64}$') {
            Stop-CvrRuntimeProbe 'process-identity'
        }
        $identityStage = 'query'
        try {
            $rows = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
                Where-Object { [long]$_.ProcessId -eq [long]$Expected.processId })
        } catch {
            $queryError = $_
            Stop-CvrRuntimeProbe 'process-identity'
        }
        $identityStage = 'image'
        $imageEvidence = Get-CvrRuntimeProbeImageEvidence -Rows $rows -ExpectedName ([string]$Expected.imageName) -CanonicalPath $CanonicalPath
        if (-not $imageEvidence.Valid) {
            if ($IdentityTrace) {
                if ($null -ne $DiagnosticJob) {
                    $tuple = Get-CvrRuntimeProbeSnapshotTuple -Rows $rows -FirstCreationUtc $DiagnosticFirstCreationUtc -NativeProcess $DiagnosticJob -ExpectedProcessId ([int]$Expected.processId)
                    Write-Host ('STCVRC_HOST_SNAPSHOT_TUPLE count={0} path={1} creation={2} jobRoot={3}' -f $tuple.Count,$tuple.Path,$tuple.Creation,$tuple.JobRoot)
                }
                Write-Host ('STCVRC_HOST_IMAGE_EVIDENCE countMatches={0} nameMatches={1} pathPresent={2} pathChecked={3} pathMatches={4}' -f
                    $imageEvidence.CountMatches,$imageEvidence.NameMatches,$imageEvidence.PathPresent,$imageEvidence.PathChecked,$imageEvidence.PathMatches)
            }
            Stop-CvrRuntimeProbe 'process-identity'
        }
        $identityStage = 'reparse'
        Assert-CvrRuntimeProbeNoReparsePath -Path $CanonicalPath
        $identityStage = 'owner'
        $ownerSid = Get-CvrRuntimeProbeOwnerSid -ProcessRecord $rows[0] -IdentityTrace:$IdentityTrace
        if ($ownerSid -cne $ExpectedOwnerSid) { Stop-CvrRuntimeProbe 'process-identity' }
        $identityStage = 'sha'
        if ((Get-CvrRuntimeProbeFileSha -Path $CanonicalPath) -cne [string]$Expected.sha256) { Stop-CvrRuntimeProbe 'process-identity' }
        $identityStage = 'acl'
        if ((Get-CvrRuntimeProbeAclSha -Path $CanonicalPath) -cne [string]$Expected.aclSha256) { Stop-CvrRuntimeProbe 'process-identity' }
        $identityStage = 'result'
        return [PSCustomObject]@{
            ProcessId = [int]$rows[0].ProcessId
            ParentProcessId = [int]$rows[0].ParentProcessId
            ImagePath = $CanonicalPath
            Sha256 = [string]$Expected.sha256
            OwnerSid = $ownerSid
            AclSha256 = Get-CvrRuntimeProbeAclSha -Path $CanonicalPath
        }
    } catch {
        if ($IdentityTrace) {
            $diagnosticError = if ($queryError) { $queryError } else { $_ }
            Write-CvrRuntimeIdentityDiagnostic -Stage $identityStage -ErrorRecord $diagnosticError
        }
        throw
    }
}

function ConvertTo-CvrRuntimeProbeLoopback {
    param([Parameter(Mandatory = $true)][string]$Address)
    try {
        $parsed = [Net.IPAddress]::Parse($Address)
        if ($parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
            -not [Net.IPAddress]::IsLoopback($parsed) -or
            $parsed.ToString() -cne $Address) {
            Stop-CvrRuntimeProbe 'input-invalid'
        }
        return $parsed
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe 'input-invalid'
    }
}

function Assert-CvrRuntimeProbeListener {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('tcp','udp')][string]$Transport,
        [Parameter(Mandatory = $true)][string]$Address,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][int]$ExpectedProcessId
    )
    if ($Port -lt 1 -or $Port -gt 65535 -or $ExpectedProcessId -le 0) {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    $null = ConvertTo-CvrRuntimeProbeLoopback -Address $Address
    try {
        if ($Transport -ceq 'tcp') {
            $all = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop)
            if ($all.Count -ne 1 -or [string]$all[0].LocalAddress -cne $Address -or
                [int]$all[0].OwningProcess -ne $ExpectedProcessId) {
                Stop-CvrRuntimeProbe 'listener-owner'
            }
        } else {
            $all = @(Get-NetUDPEndpoint -LocalPort $Port -ErrorAction Stop)
            if ($all.Count -ne 1 -or [string]$all[0].LocalAddress -cne $Address -or
                [int]$all[0].OwningProcess -ne $ExpectedProcessId) {
                Stop-CvrRuntimeProbe 'listener-owner'
            }
        }
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe 'listener-owner'
    }
    $binding = '{0}:{1}/{2}/{3}' -f $Address, $Port, $Transport, $ExpectedProcessId
    return [PSCustomObject]@{
        OwnerProcessId = $ExpectedProcessId
        BindingSha256 = Get-CvrRuntimeProbeSha256 -Bytes ([Text.UTF8Encoding]::new($false, $true).GetBytes($binding))
    }
}

function New-CvrRuntimeProbeDnsQuery {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ($Name.Length -gt 253 -or $Name -cnotmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$') {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    $id = [byte[]]::new(2)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($id) } finally { $rng.Dispose() }
    $bytes = [Collections.Generic.List[byte]]::new()
    $bytes.Add($id[0]); $bytes.Add($id[1])
    $bytes.Add([byte]1); $bytes.Add([byte]0)
    $bytes.Add([byte]0); $bytes.Add([byte]1)
    $bytes.Add([byte]0); $bytes.Add([byte]0)
    $bytes.Add([byte]0); $bytes.Add([byte]0)
    $bytes.Add([byte]0); $bytes.Add([byte]0)
    foreach ($label in $Name.Split([char]'.')) {
        $labelBytes = [Text.Encoding]::ASCII.GetBytes($label)
        if ($labelBytes.Length -lt 1 -or $labelBytes.Length -gt 63) { Stop-CvrRuntimeProbe 'input-invalid' }
        $bytes.Add([byte]$labelBytes.Length)
        foreach ($value in $labelBytes) { $bytes.Add([byte]$value) }
    }
    $bytes.Add([byte]0)
    $bytes.Add([byte]0); $bytes.Add([byte]1)
    $bytes.Add([byte]0); $bytes.Add([byte]1)
    return [PSCustomObject]@{ Bytes = [byte[]]$bytes.ToArray(); Id = $id; Name = $Name.ToLowerInvariant() }
}

function Read-CvrRuntimeProbeDnsName {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes,[Parameter(Mandatory = $true)][int]$Offset)
    $labels = [Collections.Generic.List[string]]::new()
    $position = $Offset
    $nextOffset = -1
    $jumps = 0
    $visited = @{}
    while ($true) {
        if ($position -lt 0 -or $position -ge $Bytes.Length) { Stop-CvrRuntimeProbe 'dns-response' }
        $length = [int]$Bytes[$position]
        if ($length -eq 0) {
            if ($nextOffset -lt 0) { $nextOffset = $position + 1 }
            break
        }
        if (($length -band 0xC0) -eq 0xC0) {
            if ($position + 1 -ge $Bytes.Length) { Stop-CvrRuntimeProbe 'dns-response' }
            $pointer = (($length -band 0x3F) -shl 8) -bor [int]$Bytes[$position + 1]
            if ($pointer -lt 12 -or $pointer -ge $Bytes.Length -or $visited.ContainsKey($pointer)) {
                Stop-CvrRuntimeProbe 'dns-response'
            }
            $visited[$pointer] = $true
            if ($nextOffset -lt 0) { $nextOffset = $position + 2 }
            $position = $pointer
            $jumps++
            if ($jumps -gt 16) { Stop-CvrRuntimeProbe 'dns-response' }
            continue
        }
        if (($length -band 0xC0) -ne 0 -or $length -gt 63 -or $position + 1 + $length -gt $Bytes.Length) {
            Stop-CvrRuntimeProbe 'dns-response'
        }
        $position++
        $label = [Text.Encoding]::ASCII.GetString($Bytes, $position, $length)
        if ($label -cnotmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$') { Stop-CvrRuntimeProbe 'dns-response' }
        $labels.Add($label.ToLowerInvariant())
        if ($labels.Count -gt 127) { Stop-CvrRuntimeProbe 'dns-response' }
        $position += $length
    }
    return [PSCustomObject]@{ Name = [string]::Join('.', $labels.ToArray()); NextOffset = $nextOffset }
}

function Get-CvrRuntimeProbeUInt16 {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes,[Parameter(Mandatory = $true)][int]$Offset)
    if ($Offset -lt 0 -or $Offset + 1 -ge $Bytes.Length) { Stop-CvrRuntimeProbe 'dns-response' }
    return (([int]$Bytes[$Offset] -shl 8) -bor [int]$Bytes[$Offset + 1])
}

function Assert-CvrRuntimeProbeDnsResponse {
    param(
        [Parameter(Mandatory = $true)][byte[]]$Response,
        [Parameter(Mandatory = $true)][object]$Query,
        [Parameter(Mandatory = $true)][string]$ExpectedAddress
    )
    if ($Response.Length -lt 17 -or $Response[0] -ne $Query.Id[0] -or $Response[1] -ne $Query.Id[1]) {
        Stop-CvrRuntimeProbe 'dns-response'
    }
    $flags = ([int]$Response[2] -shl 8) -bor [int]$Response[3]
    $questionCount = Get-CvrRuntimeProbeUInt16 -Bytes $Response -Offset 4
    $answerCount = Get-CvrRuntimeProbeUInt16 -Bytes $Response -Offset 6
    if (($flags -band 0x8000) -eq 0 -or ($flags -band 0x7800) -ne 0 -or
        ($flags -band 0x0200) -ne 0 -or ($flags -band 0x000F) -ne 0 -or
        $questionCount -ne 1 -or $answerCount -lt 1 -or $answerCount -gt 16) {
        Stop-CvrRuntimeProbe 'dns-response'
    }
    $question = Read-CvrRuntimeProbeDnsName -Bytes $Response -Offset 12
    if ($question.Name -cne $Query.Name -or
        (Get-CvrRuntimeProbeUInt16 -Bytes $Response -Offset $question.NextOffset) -ne 1 -or
        (Get-CvrRuntimeProbeUInt16 -Bytes $Response -Offset ($question.NextOffset + 2)) -ne 1) {
        Stop-CvrRuntimeProbe 'dns-response'
    }
    $cursor = $question.NextOffset + 4
    $expected = [Net.IPAddress]::Parse($ExpectedAddress).GetAddressBytes()
    $found = $false
    for ($index = 0; $index -lt $answerCount; $index++) {
        $owner = Read-CvrRuntimeProbeDnsName -Bytes $Response -Offset $cursor
        $cursor = $owner.NextOffset
        if ($cursor + 9 -ge $Response.Length) { Stop-CvrRuntimeProbe 'dns-response' }
        $type = Get-CvrRuntimeProbeUInt16 -Bytes $Response -Offset $cursor
        $class = Get-CvrRuntimeProbeUInt16 -Bytes $Response -Offset ($cursor + 2)
        $length = Get-CvrRuntimeProbeUInt16 -Bytes $Response -Offset ($cursor + 8)
        $cursor += 10
        if ($cursor + $length -gt $Response.Length) { Stop-CvrRuntimeProbe 'dns-response' }
        if ($owner.Name -cne $Query.Name -or $class -ne 1) { Stop-CvrRuntimeProbe 'dns-response' }
        if ($type -eq 1) {
            if ($length -ne 4) { Stop-CvrRuntimeProbe 'dns-response' }
            $same = $true
            for ($octet = 0; $octet -lt 4; $octet++) {
                if ($Response[$cursor + $octet] -ne $expected[$octet]) { $same = $false }
            }
            if ($same) { $found = $true }
        }
        $cursor += $length
    }
    if (-not $found) { Stop-CvrRuntimeProbe 'dns-response' }
    return Get-CvrRuntimeProbeSha256 -Bytes $Response
}

function Invoke-CvrRuntimeProbeDns {
    param([Parameter(Mandatory = $true)][object]$Probe,[Parameter(Mandatory = $true)][int]$CoreProcessId)
    if ([string]$Probe.protocol -cne 'dns' -or
        ($Probe.port -isnot [int] -and $Probe.port -isnot [long]) -or
        ($Probe.timeoutMs -isnot [int] -and $Probe.timeoutMs -isnot [long]) -or
        [int]$Probe.timeoutMs -lt 100 -or [int]$Probe.timeoutMs -gt 10000 -or
        [string]$Probe.expectedAddress -cnotmatch '^\d{1,3}(?:\.\d{1,3}){3}$') {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    try {
        $expectedIp = [Net.IPAddress]::Parse([string]$Probe.expectedAddress)
        if ($expectedIp.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
            $expectedIp.ToString() -cne [string]$Probe.expectedAddress) {
            Stop-CvrRuntimeProbe 'input-invalid'
        }
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    $address = [string]$Probe.address
    $null = Assert-CvrRuntimeProbeListener -Transport 'udp' -Address $address -Port ([int]$Probe.port) -ExpectedProcessId $CoreProcessId
    $query = New-CvrRuntimeProbeDnsQuery -Name ([string]$Probe.questionName)
    $udp = [Net.Sockets.UdpClient]::new()
    $udp.Client.SendTimeout = [int]$Probe.timeoutMs
    $udp.Client.ReceiveTimeout = [int]$Probe.timeoutMs
    try {
        $udp.Connect($address, [int]$Probe.port)
        $null = $udp.Send($query.Bytes, $query.Bytes.Length)
        $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        try {
            $response = $udp.Receive([ref]$remote)
        } catch [Net.Sockets.SocketException] {
            if ($_.Exception.SocketErrorCode -in @([Net.Sockets.SocketError]::TimedOut,[Net.Sockets.SocketError]::WouldBlock)) {
                Stop-CvrRuntimeProbe 'dns-timeout'
            }
            Stop-CvrRuntimeProbe 'dns-response'
        }
        if ([string]$remote.Address -cne $address -or [int]$remote.Port -ne [int]$Probe.port) {
            Stop-CvrRuntimeProbe 'dns-response'
        }
        $responseSha = Assert-CvrRuntimeProbeDnsResponse -Response $response -Query $query -ExpectedAddress ([string]$Probe.expectedAddress)
        $null = Assert-CvrRuntimeProbeListener -Transport 'udp' -Address $address -Port ([int]$Probe.port) -ExpectedProcessId $CoreProcessId
        return [PSCustomObject]@{
            Protocol = 'dns'
            Passed = [bool]$true
            ObservedAtUtcMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            ProcessId = $CoreProcessId
            ResponseSha256 = $responseSha
        }
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe 'dns-response'
    } finally {
        $udp.Dispose()
    }
}

function Read-CvrRuntimeProbeBody {
    param(
        [Parameter(Mandatory = $true)][IO.Stream]$Stream,
        [Parameter(Mandatory = $true)][DateTime]$Deadline,
        [Parameter(Mandatory = $true)][Threading.CancellationTokenSource]$Cancellation
    )
    $memory = [IO.MemoryStream]::new()
    $buffer = [byte[]]::new(4096)
    try {
        while ($true) {
            Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
            $script:cvrRuntimeProbeHttpPhase = 'body-read'
            $readTask = $Stream.ReadAsync($buffer, 0, $buffer.Length, $Cancellation.Token)
            $read = [int](Wait-CvrRuntimeProbeTask -Task $readTask -Deadline $Deadline -Cancellation $Cancellation)
            Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
            if ($read -eq 0) { break }
            $script:cvrRuntimeProbeHttpPhase = 'body-size'
            if ($memory.Length + $read -gt 65536) { Stop-CvrRuntimeProbe 'http-response' }
            $script:cvrRuntimeProbeHttpPhase = 'body-read'
            $memory.Write($buffer, 0, $read)
        }
        Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
        $script:cvrRuntimeProbeHttpPhase = 'body-digest'
        $bodySha = Get-CvrRuntimeProbeSha256 -Bytes ([byte[]]$memory.ToArray())
        Assert-CvrRuntimeProbeDeadline -Deadline $Deadline -Cancellation $Cancellation
        return $bodySha
    } finally {
        $memory.Dispose()
    }
}

function Invoke-CvrRuntimeProbeHttp {
    param(
        [Parameter(Mandatory = $true)][object]$Probe,
        [Parameter(Mandatory = $true)][int]$CoreProcessId,
        [Parameter(Mandatory = $true)][string]$Challenge
    )
    if ([string]$Probe.protocol -cnotin @('http','https') -or
        ($Probe.proxyPort -isnot [int] -and $Probe.proxyPort -isnot [long]) -or
        ($Probe.expectedStatus -isnot [int] -and $Probe.expectedStatus -isnot [long]) -or
        ($Probe.timeoutMs -isnot [int] -and $Probe.timeoutMs -isnot [long]) -or
        [int]$Probe.timeoutMs -lt 100 -or [int]$Probe.timeoutMs -gt 15000 -or
        [int]$Probe.expectedStatus -lt 100 -or [int]$Probe.expectedStatus -gt 599 -or
        [string]$Probe.expectedBodySha256 -cnotmatch '^[0-9a-f]{64}$') {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    $proxyAddress = [string]$Probe.proxyAddress
    $null = Assert-CvrRuntimeProbeListener -Transport 'tcp' -Address $proxyAddress -Port ([int]$Probe.proxyPort) -ExpectedProcessId $CoreProcessId
    try {
        $target = [Uri]::new([string]$Probe.url, [UriKind]::Absolute)
    } catch {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    if ($target.Scheme -cnotin @('http','https') -or [string]$target.Scheme -cne [string]$Probe.protocol -or
        -not [string]::IsNullOrEmpty($target.UserInfo) -or
        -not [string]::IsNullOrEmpty($target.Fragment) -or
        $target.AbsoluteUri.Length -gt 2048) {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    $proxyUri = [Uri]::new(('http://{0}:{1}/' -f $proxyAddress, [int]$Probe.proxyPort), [UriKind]::Absolute)
    $proxy = [Net.WebProxy]::new($proxyUri, $false)
    $script:cvrRuntimeProbeHttpPhase = 'proxy-bypass'
    if ($proxy.IsBypassed($target)) { Stop-CvrRuntimeProbe 'http-response' }
    $script:cvrRuntimeProbeHttpPhase = 'assembly-load'
    $httpAssemblyName = 'System.Net.Http, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a'
    try {
        $httpAssembly = [Reflection.Assembly]::Load($httpAssemblyName)
        if (-not $httpAssembly -or -not $httpAssembly.GlobalAssemblyCache -or
            [string]$httpAssembly.FullName -cne $httpAssemblyName) {
            Stop-CvrRuntimeProbe 'http-response'
        }
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        Stop-CvrRuntimeProbe 'http-response'
    }
    $script:cvrRuntimeProbeHttpPhase = 'handler-setup'
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $true
    $handler.Proxy = $proxy
    $handler.AllowAutoRedirect = $false
    $handler.UseDefaultCredentials = $false
    $handler.PreAuthenticate = $false
    $handler.UseCookies = $false
    $handler.DefaultProxyCredentials = $null
    $handler.MaxResponseHeadersLength = 16
    $client = [Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
    $script:cvrRuntimeProbeHttpPhase = 'request-setup'
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $target)
    $null = $request.Headers.TryAddWithoutValidation('X-CVR-Probe-Challenge', $Challenge)
    $request.Headers.CacheControl = [Net.Http.Headers.CacheControlHeaderValue]::new()
    $request.Headers.CacheControl.NoCache = $true
    $cancel = [Threading.CancellationTokenSource]::new()
    $response = $null
    $deadline = [DateTime]::UtcNow.AddMilliseconds([int]$Probe.timeoutMs)
    try {
        $script:cvrRuntimeProbeHttpPhase = 'send-wait'
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        $send = $client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cancel.Token)
        $response = Wait-CvrRuntimeProbeTask -Task $send -Deadline $deadline -Cancellation $cancel
        $script:cvrRuntimeProbeHttpPhase = 'send-result'
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        $script:cvrRuntimeProbeHttpPhase = 'response-headers'
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        if ([int]$response.StatusCode -ne [int]$Probe.expectedStatus -or
            ($response.Content.Headers.ContentLength -and [long]$response.Content.Headers.ContentLength -gt 65536)) {
            Stop-CvrRuntimeProbe 'http-response'
        }
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        $script:cvrRuntimeProbeHttpPhase = 'stream-open'
        $streamTask = $response.Content.ReadAsStreamAsync()
        $bodyStream = Wait-CvrRuntimeProbeTask -Task $streamTask -Deadline $deadline -Cancellation $cancel
        $script:cvrRuntimeProbeHttpPhase = 'stream-result'
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        try {
            $script:cvrRuntimeProbeHttpPhase = 'body-read'
            $bodySha = Read-CvrRuntimeProbeBody -Stream $bodyStream -Deadline $deadline -Cancellation $cancel
        } finally {
            if ($bodyStream) { $bodyStream.Dispose() }
        }
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        if ($bodySha -cne [string]$Probe.expectedBodySha256) { Stop-CvrRuntimeProbe 'http-response' }
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        $script:cvrRuntimeProbeHttpPhase = 'listener-recheck'
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        try {
            $null = Assert-CvrRuntimeProbeListener -Transport 'tcp' -Address $proxyAddress -Port ([int]$Probe.proxyPort) -ExpectedProcessId $CoreProcessId
        } catch {
            Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
            throw
        }
        Assert-CvrRuntimeProbeDeadline -Deadline $deadline -Cancellation $cancel
        $script:cvrRuntimeProbeHttpPhase = 'verified'
    } catch {
        if ($_.Exception.Message -match '^CVR_RUNTIME_PROBE:') { throw }
        if ($_.Exception.GetBaseException() -is [OperationCanceledException] -or
            $_.Exception.GetBaseException() -is [Threading.Tasks.TaskCanceledException]) {
            Stop-CvrRuntimeProbe 'http-timeout'
        }
        Stop-CvrRuntimeProbe 'http-response'
    } finally {
        if ($response) { $response.Dispose() }
        $request.Dispose()
        $client.Dispose()
        try {
            if ([DateTime]::UtcNow -ge $deadline) {
                $cancel.Cancel()
                Stop-CvrRuntimeProbe 'http-timeout'
            }
            $cancel.Cancel()
        } finally {
            $cancel.Dispose()
        }
    }
    if ([DateTime]::UtcNow -ge $deadline) { Stop-CvrRuntimeProbe 'http-timeout' }
    return New-CvrRuntimeProbeHttpSuccess -Probe $Probe -CoreProcessId $CoreProcessId -BodySha256 $bodySha -Deadline $deadline
}

if ($Mode -ceq 'Library') { return }

try {
    if ($Mode -cne 'Probe') { Stop-CvrRuntimeProbe 'input-invalid' }
    $root = [IO.Path]::GetFullPath($ExpectedStageRoot)
    $networkLabRoot = [IO.Path]::GetFullPath((Join-Path $root 'tools\network-lab'))
    if ([IO.Path]::GetFullPath($PSScriptRoot) -ine $networkLabRoot) { Stop-CvrRuntimeProbe 'stage-binding' }
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $root -Directory -FailureReason 'stage-binding'
    $toolsRoot = Join-Path $root 'tools'
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $toolsRoot -Directory -FailureReason 'stage-binding'
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $networkLabRoot -Directory -FailureReason 'stage-binding'
    $manifestPath = Join-Path $root 'source-manifest.json'
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $manifestPath -FailureReason 'stage-binding'
    $manifestBytes = Read-CvrRuntimeProbeLockedFile -Path $manifestPath -MaximumBytes 1048576 -FailureReason 'stage-binding'
    $manifestSha = Get-CvrRuntimeProbeSha256 -Bytes $manifestBytes
    if ($manifestSha -ine $ExpectedPackageManifestSha256.ToLowerInvariant()) { Stop-CvrRuntimeProbe 'stage-binding' }
    $manifestText = [Text.UTF8Encoding]::new($false, $true).GetString($manifestBytes)
    $manifest = ConvertFrom-Json -InputObject $manifestText -ErrorAction Stop
    if ($manifest -isnot [PSCustomObject] -or
        ($manifest.schemaVersion -isnot [int] -and $manifest.schemaVersion -isnot [long]) -or
        [long]$manifest.schemaVersion -ne 1) {
        Stop-CvrRuntimeProbe 'stage-binding'
    }
    $helperRelative = 'tools/network-lab/windows_idle_runtime_probes.ps1'
    $transactionRelative = 'tools/network-lab/windows_idle_transaction.ps1'
    $helperPath = [IO.Path]::GetFullPath($PSCommandPath)
    $transactionPath = Join-Path $networkLabRoot 'windows_idle_transaction.ps1'
    $helperEntrySha = Get-CvrRuntimeProbeManifestSha -Manifest $manifest -RelativePath $helperRelative
    $transactionEntrySha = Get-CvrRuntimeProbeManifestSha -Manifest $manifest -RelativePath $transactionRelative
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $helperPath -FailureReason 'stage-binding'
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $transactionPath -FailureReason 'stage-binding'
    $helperBytes = Read-CvrRuntimeProbeLockedFile -Path $helperPath -MaximumBytes 1048576 -FailureReason 'stage-binding'
    $transactionBytes = Read-CvrRuntimeProbeLockedFile -Path $transactionPath -MaximumBytes 1048576 -FailureReason 'stage-binding'
    if ((Get-CvrRuntimeProbeSha256 -Bytes $helperBytes) -cne $helperEntrySha -or
        (Get-CvrRuntimeProbeSha256 -Bytes $transactionBytes) -cne $transactionEntrySha) {
        Stop-CvrRuntimeProbe 'stage-binding'
    }
    . $transactionPath
    $script:cvrRuntimeProbeStageBinding = Get-CvrIdlePackageStageBinding -StageRoot $root -ExpectedStageRoot $root -ExpectedPackageManifestSha256 $ExpectedPackageManifestSha256
    if ([string]$script:cvrRuntimeProbeStageBinding.StageRoot -ine $root -or
        [string]$script:cvrRuntimeProbeStageBinding.SourceManifestSha256 -ine $ExpectedPackageManifestSha256.ToLowerInvariant()) {
        Stop-CvrRuntimeProbe 'stage-binding'
    }

    $localRoot = [IO.Path]::GetFullPath((Join-Path $root 'local'))
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $localRoot -Directory -FailureReason 'input-protection'
    $requestFullPath = [IO.Path]::GetFullPath($RequestPath)
    if ([IO.Path]::GetDirectoryName($requestFullPath) -ine $localRoot -or
        [IO.Path]::GetFileName($requestFullPath) -cnotmatch '^runtime-probe-[0-9a-f]{32}\.json$') {
        Stop-CvrRuntimeProbe 'input-protection'
    }
    $null = Assert-CvrRuntimeProbeProtectedItem -Path $requestFullPath -FailureReason 'input-protection'
    $requestBytes = Read-CvrRuntimeProbeLockedFile -Path $requestFullPath -MaximumBytes 65536 -FailureReason 'input-protection'
    $requestText = [Text.UTF8Encoding]::new($false, $true).GetString($requestBytes)
    $probeRequest = ConvertFrom-Json -InputObject $requestText -ErrorAction Stop

    $rootProperties = @('schemaVersion','challenge','candidateCoreSha256','candidateGuiSha256','candidateServiceExeSha256','service','core','probes')
    if ($probeRequest -isnot [PSCustomObject] -or
        @($probeRequest.PSObject.Properties | ForEach-Object { $_.Name }).Count -ne $rootProperties.Count) {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    foreach ($property in $rootProperties) { if (-not $probeRequest.PSObject.Properties[$property]) { Stop-CvrRuntimeProbe 'input-invalid' } }
    if (($probeRequest.schemaVersion -isnot [int] -and $probeRequest.schemaVersion -isnot [long]) -or
        [long]$probeRequest.schemaVersion -ne 1 -or
        [string]$probeRequest.challenge -cnotmatch '^[0-9a-f]{32}$' -or
        [string]$probeRequest.candidateCoreSha256 -cnotmatch '^[0-9a-f]{64}$' -or
        [string]$probeRequest.candidateGuiSha256 -cnotmatch '^[0-9a-f]{64}$' -or
        [string]$probeRequest.candidateServiceExeSha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $probeRequest.service -isnot [PSCustomObject] -or $probeRequest.core -isnot [PSCustomObject] -or
        @($probeRequest.probes).Count -ne 2) {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    $serviceProperties = @('processId','imagePath','imageName','sha256','ownerSid','aclSha256')
    $coreProperties = @('processId','imagePath','imageName','sha256','aclSha256')
    if (@($probeRequest.service.PSObject.Properties | ForEach-Object { $_.Name }).Count -ne $serviceProperties.Count -or
        @($probeRequest.core.PSObject.Properties | ForEach-Object { $_.Name }).Count -ne $coreProperties.Count) {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    foreach ($property in $serviceProperties) { if (-not $probeRequest.service.PSObject.Properties[$property]) { Stop-CvrRuntimeProbe 'input-invalid' } }
    foreach ($property in $coreProperties) { if (-not $probeRequest.core.PSObject.Properties[$property]) { Stop-CvrRuntimeProbe 'input-invalid' } }

    $dnsRows = @($probeRequest.probes | Where-Object { [string]$_.protocol -ceq 'dns' })
    $httpRows = @($probeRequest.probes | Where-Object { [string]$_.protocol -cin @('http','https') })
    if ($dnsRows.Count -ne 1 -or $httpRows.Count -ne 1) { Stop-CvrRuntimeProbe 'input-invalid' }
    $dns = $dnsRows[0]
    $http = $httpRows[0]
    $dnsProperties = @('protocol','address','port','questionName','expectedAddress','timeoutMs')
    $httpProperties = @('protocol','proxyAddress','proxyPort','url','expectedStatus','expectedBodySha256','timeoutMs')
    if (@($dns.PSObject.Properties | ForEach-Object { $_.Name }).Count -ne $dnsProperties.Count -or
        @($http.PSObject.Properties | ForEach-Object { $_.Name }).Count -ne $httpProperties.Count) {
        Stop-CvrRuntimeProbe 'input-invalid'
    }
    foreach ($property in $dnsProperties) { if (-not $dns.PSObject.Properties[$property]) { Stop-CvrRuntimeProbe 'input-invalid' } }
    foreach ($property in $httpProperties) { if (-not $http.PSObject.Properties[$property]) { Stop-CvrRuntimeProbe 'input-invalid' } }

    $manifestCoreSha = Get-CvrRuntimeProbeManifestSha -Manifest $manifest -RelativePath 'payload/verge-mihomo.exe'
    $manifestServiceSha = Get-CvrRuntimeProbeManifestSha -Manifest $manifest -RelativePath 'payload/cvr-2.5.10/clash-verge-service.exe'
    if ([string]$probeRequest.candidateCoreSha256 -cne $manifestCoreSha -or
        [string]$probeRequest.candidateServiceExeSha256 -cne $manifestServiceSha) {
        Stop-CvrRuntimeProbe 'stage-binding'
    }
    if ([string]$probeRequest.core.sha256 -cne $manifestCoreSha -or
        [string]$probeRequest.service.sha256 -cne $manifestServiceSha) {
        Stop-CvrRuntimeProbe 'process-identity'
    }
    $servicePath = [IO.Path]::GetFullPath([string]$probeRequest.service.imagePath)
    $corePath = [IO.Path]::GetFullPath([string]$probeRequest.core.imagePath)
    if (-not [IO.Path]::IsPathRooted([string]$probeRequest.service.imagePath) -or
        -not [IO.Path]::IsPathRooted([string]$probeRequest.core.imagePath) -or
        [string]$probeRequest.service.ownerSid -cnotmatch '^S-\d(-\d+)+$' -or
        [long]$probeRequest.service.processId -eq [long]$probeRequest.core.processId) {
        Stop-CvrRuntimeProbe 'process-identity'
    }
    $startUtc = [DateTime]::UtcNow
    $serviceIdentity = Assert-CvrRuntimeProbeProcess -Expected $probeRequest.service -CanonicalPath $servicePath -ExpectedOwnerSid ([string]$probeRequest.service.ownerSid)
    $coreIdentity = Assert-CvrRuntimeProbeProcess -Expected $probeRequest.core -CanonicalPath $corePath -ExpectedOwnerSid ([string]$probeRequest.service.ownerSid)
    if ($coreIdentity.ParentProcessId -ne $serviceIdentity.ProcessId) { Stop-CvrRuntimeProbe 'process-identity' }
    $dnsEvidence = Invoke-CvrRuntimeProbeDns -Probe $dns -CoreProcessId $coreIdentity.ProcessId
    $httpEvidence = Invoke-CvrRuntimeProbeHttp -Probe $http -CoreProcessId $coreIdentity.ProcessId -Challenge ([string]$probeRequest.challenge)
    $serviceAfter = Assert-CvrRuntimeProbeProcess -Expected $probeRequest.service -CanonicalPath $servicePath -ExpectedOwnerSid ([string]$probeRequest.service.ownerSid)
    $coreAfter = Assert-CvrRuntimeProbeProcess -Expected $probeRequest.core -CanonicalPath $corePath -ExpectedOwnerSid ([string]$probeRequest.service.ownerSid)
    if ($coreAfter.ParentProcessId -ne $serviceAfter.ProcessId -or
        $serviceIdentity.AclSha256 -cne $serviceAfter.AclSha256 -or
        $coreIdentity.AclSha256 -cne $coreAfter.AclSha256) {
        Stop-CvrRuntimeProbe 'process-identity'
    }
    $dnsBinding = Assert-CvrRuntimeProbeListener -Transport 'udp' -Address ([string]$dns.address) -Port ([int]$dns.port) -ExpectedProcessId $coreAfter.ProcessId
    $httpBinding = Assert-CvrRuntimeProbeListener -Transport 'tcp' -Address ([string]$http.proxyAddress) -Port ([int]$http.proxyPort) -ExpectedProcessId $coreAfter.ProcessId
    $completedUtc = [DateTime]::UtcNow
    $script:cvrRuntimeProbeResult = [ordered]@{
        schemaVersion = 1
        status = 'PASS'
        reason = 'verified'
        exitCode = 0
        timedOut = [bool]$false
        challenge = [string]$probeRequest.challenge
        candidateCoreSha256 = [string]$probeRequest.candidateCoreSha256
        candidateGuiSha256 = [string]$probeRequest.candidateGuiSha256
        candidateServiceExeSha256 = [string]$probeRequest.candidateServiceExeSha256
        serviceProcessId = [int]$serviceIdentity.ProcessId
        serviceImageSha256 = [string]$serviceIdentity.Sha256
        serviceAclSha256 = [string]$serviceAfter.AclSha256
        sourceManifestSha256 = [string]$script:cvrRuntimeProbeStageBinding.SourceManifestSha256
        startedAtUtcMs = [DateTimeOffset]::new($startUtc).ToUnixTimeMilliseconds()
        completedAtUtcMs = [DateTimeOffset]::new($completedUtc).ToUnixTimeMilliseconds()
        probes = @(
            [ordered]@{
                protocol = 'dns'
                passed = [bool]$true
                observedAtUtcMs = [long]$dnsEvidence.ObservedAtUtcMs
                processId = [int]$dnsEvidence.ProcessId
                coreSha256 = [string]$coreIdentity.Sha256
                listenerOwnerPid = [int]$dnsBinding.OwnerProcessId
                listenerBindingSha256 = [string]$dnsBinding.BindingSha256
                responseSha256 = [string]$dnsEvidence.ResponseSha256
                route = 'direct-core-dns-listener'
            },
            [ordered]@{
                protocol = [string]$http.protocol
                passed = [bool]$true
                observedAtUtcMs = [long]$httpEvidence.ObservedAtUtcMs
                processId = [int]$httpEvidence.ProcessId
                coreSha256 = [string]$coreIdentity.Sha256
                listenerOwnerPid = [int]$httpBinding.OwnerProcessId
                listenerBindingSha256 = [string]$httpBinding.BindingSha256
                responseSha256 = [string]$httpEvidence.ResponseSha256
                route = 'explicit-core-proxy'
            }
        )
    }
    $script:cvrRuntimeProbeExitCode = 0
} catch {
    $reason = 'internal'
    $message = [string]$_.Exception.GetBaseException().Message
    if ($message -cmatch '^CVR_RUNTIME_PROBE:(stage-binding|input-protection|process-identity|listener-owner|input-invalid|dns-timeout|dns-response|http-timeout|http-response)$') {
        $reason = $Matches[1]
    }
    if ($script:cvrRuntimeProbeHttpPhase -cin @('proxy-bypass','assembly-load','handler-setup','request-setup','send-wait','send-result','response-headers','stream-open','stream-result','body-read','body-size','body-digest','listener-recheck','verified')) {
        [Console]::Error.WriteLine(('CVR_RUNTIME_PROBE_HTTP_PHASE={0}' -f $script:cvrRuntimeProbeHttpPhase))
    }
    $script:cvrRuntimeProbeResult = [ordered]@{
        schemaVersion = 1
        status = 'FAIL'
        reason = $reason
        exitCode = 1
        timedOut = [bool]($reason -in @('dns-timeout','http-timeout'))
    }
    $script:cvrRuntimeProbeExitCode = 1
} finally {
    if ($script:cvrRuntimeProbeStageBinding -and $script:cvrRuntimeProbeStageBinding.OpenFiles) {
        foreach ($handle in $script:cvrRuntimeProbeStageBinding.OpenFiles) {
            if ($handle) { try { $handle.Dispose() } catch {} }
        }
    }
    foreach ($handle in $script:cvrRuntimeProbeOpenHandles) {
        if ($handle) { try { $handle.Dispose() } catch {} }
    }
    foreach ($handle in $script:cvrRuntimeProbeTargetHandles.Values) {
        if ($handle) { try { $handle.Dispose() } catch {} }
    }
}
[Console]::Out.WriteLine((ConvertTo-Json -InputObject $script:cvrRuntimeProbeResult -Depth 8 -Compress))
exit $script:cvrRuntimeProbeExitCode
