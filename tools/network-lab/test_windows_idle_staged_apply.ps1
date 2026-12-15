[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageRoot,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPackageManifestSha256
)

$ErrorActionPreference = 'Stop'
$stageManifestSha256 = $ExpectedPackageManifestSha256
$driverStageBinding = $null
$driverBootstrapHandles = [Collections.Generic.List[IO.FileStream]]::new()
$phase = 'stage-root'
$applyPassed = $false
$fixtureFailureType = $null
$fixtureFailureCommand = 'unknown'
$fixtureFailureParameter = 'unknown'
$fixtureFailureErrorId = 'unknown'
$fixtureFailureLine = 0
$fixtureFailureScriptRole = 'unknown'
$fixtureFailureAssertion = 'unknown'

function Get-CaptureOperatorPhaseRecords([string]$Path) {
    $pattern = '^(?<phase>guard-(?:baseline|pin-(?:gui258|serviceExe258|programFilesCore|serviceCore|candidateCore|updateInstaller|updateHelper|recoveryInstaller|recoveryHelper)|core-(?:programFilesCore|serviceCore)-(?:backup|live|backup-(?:metadata|paths|directory-acl|file-acl|read|sha256)))-(?:start|complete)|worker-pending|(?:package-stage|plan|capture-receipt|normalize-capture|idle-baseline|synthetic-delay)-(?:start|complete)|operator-start|binding-start|binding-complete|observe-start|capture-guard|rollback-paths|rollback-legacy-state|rollback-gui-preimage|rollback-service-preimage|rollback-target-capture|rollback-state-validation|capture-start|plan-start|preflight-start|post-preflight-observation|complete|plan-writer-(?:capture-validation|rollback-validation|stage-binding|receipt-validation|plan-write)-(?:start|complete)|(?:capture|plan|preflight)-(?:request-serialize|process-start|stdin-write|stdin-closed|stdin-empty|child-wait|child-exited|output-drain|complete))\|(?<milliseconds>[0-9]{1,8})$'
    $records = [Collections.Generic.List[object]]::new()
    foreach ($line in [IO.File]::ReadAllLines($Path,[Text.Encoding]::ASCII)) {
        $match = [regex]::Match($line,$pattern)
        if (-not $match.Success) { continue }
        $milliseconds = [int]$match.Groups['milliseconds'].Value
        if ($milliseconds -gt 300000) { continue }
        $records.Add([PSCustomObject]@{
            Phase = [string]$match.Groups['phase'].Value
            Milliseconds = $milliseconds
        })
    }
    return $records.ToArray()
}



try {
    $stagePath = [IO.Path]::GetFullPath($StageRoot)
    $stageItem = Get-Item -LiteralPath $stagePath -Force -ErrorAction Stop
    if (-not $stageItem.PSIsContainer -or
        (([int]$stageItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'stage-root'
    }

    $phase = 'manifest'
    $manifestPath = Join-Path $stagePath 'source-manifest.json'
    $manifestItem = Get-Item -LiteralPath $manifestPath -Force -ErrorAction Stop
    if ($manifestItem.PSIsContainer -or (([int]$manifestItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or $manifestItem.Length -gt 1048576) { throw 'manifest-file' }
    $manifestStream = [IO.File]::Open($manifestPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $driverBootstrapHandles.Add($manifestStream)
    $manifestHash = (Get-FileHash -InputStream $manifestStream -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($manifestHash -cne $stageManifestSha256.ToLowerInvariant()) { throw 'manifest-pin' }
    $manifestStream.Position = 0
    $manifestReader = [IO.StreamReader]::new($manifestStream,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
    try { $manifestText = $manifestReader.ReadToEnd() } finally { $manifestReader.Dispose() }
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
        $stageStream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $driverBootstrapHandles.Add($stageStream)
        $actualSha256 = (Get-FileHash -InputStream $stageStream -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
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
    $driverStageBinding = Get-CvrIdlePackageStageBinding -StageRoot $stagePath -ExpectedStageRoot $stagePath -ExpectedPackageManifestSha256 $stageManifestSha256
    $probeLibrary = Join-Path $networkLabRoot 'windows_idle_runtime_probes.ps1'
    . $probeLibrary -Mode Library -ExpectedStageRoot $stagePath -ExpectedPackageManifestSha256 $stageManifestSha256

    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_REPOSITORY -ne 'smart-tinker/stcvrc' -or
        [IO.Path]::GetFullPath([string]$env:STCVRC_STAGE_ROOT) -ine $stagePath) { throw 'hosted-runner' }
    $script:uninstallRelative = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge'
    $script:allowedInstallDirs = @(
        (Join-Path $env:ProgramFiles 'Clash Verge'), (Join-Path $env:LOCALAPPDATA 'Clash Verge')
    ) | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd([char]92) }
    $phase = 'identity-diagnostic-guard'
    $diagnosticPath = Join-Path $env:SystemRoot 'System32\fixture.exe'
    $diagnosticExpected = [PSCustomObject]@{
        processId=[int]1; imagePath=$diagnosticPath; imageName='fixture.exe'
        sha256=('0' * 64); aclSha256=('0' * 64)
    }
    $diagnosticLines = [Collections.Generic.List[string]]::new()
    $diagnosticRefused = $false
    try {
        & {
            function Get-CimInstance { throw [UnauthorizedAccessException]::new('sensitive-fixture-value') }
            Assert-CvrRuntimeProbeProcess -Expected $diagnosticExpected -CanonicalPath $diagnosticPath -ExpectedOwnerSid 'S-1-0-0' -IdentityTrace
        } 6>&1 | ForEach-Object { $diagnosticLines.Add([string]$_) }
    } catch {
        $diagnosticRefused = $_.Exception.Message -ceq 'CVR_RUNTIME_PROBE:process-identity'
    }
    if (-not $diagnosticRefused -or $diagnosticLines.Count -ne 1 -or
        $diagnosticLines[0] -notmatch '^STCVRC_HOST_IDENTITY_DIAGNOSTIC stage=query category=access status=unknown nativeCode=unknown hresult=(?:unknown|80070005)$' -or
        $diagnosticLines[0].Contains('sensitive-fixture-value')) { throw 'identity-diagnostic-query-contract' }
    Write-Host 'STCVRC_CASE issue=135 case=identity-query-diagnostic result=PASS refused=True redacted=True'
    $ownerDiagnosticLines = [Collections.Generic.List[string]]::new()
    $ownerDiagnosticRefused = $false
    try {
        & {
            function Invoke-CimMethod { throw [UnauthorizedAccessException]::new('sensitive-fixture-value') }
            Get-CvrRuntimeProbeOwnerSid -ProcessRecord ([PSCustomObject]@{}) -IdentityTrace
        } 6>&1 | ForEach-Object { $ownerDiagnosticLines.Add([string]$_) }
    } catch {
        $ownerDiagnosticRefused = $_.Exception.Message -ceq 'CVR_RUNTIME_PROBE:process-identity'
    }
    if (-not $ownerDiagnosticRefused -or $ownerDiagnosticLines.Count -ne 1 -or
        $ownerDiagnosticLines[0] -notmatch '^STCVRC_HOST_IDENTITY_DIAGNOSTIC stage=owner-cim category=access status=unknown nativeCode=unknown hresult=(?:unknown|80070005)$' -or
        $ownerDiagnosticLines[0].Contains('sensitive-fixture-value')) { throw 'identity-diagnostic-owner-contract' }
    Write-Host 'STCVRC_CASE issue=135 case=identity-owner-diagnostic result=PASS refused=True redacted=True'


    $cimDiagnosticError = $null
    try { $null = Get-CimInstance -Namespace 'root/cimv2' -ClassName 'STCVRC_Issue135_MissingClass' -ErrorAction Stop }
    catch { $cimDiagnosticError = $_ }
    if (-not $cimDiagnosticError -or $cimDiagnosticError.Exception.GetType().FullName -cne 'Microsoft.Management.Infrastructure.CimException') {
        throw 'identity-cim-fixture-exception'
    }
    $cimNativeCode = [int]$cimDiagnosticError.Exception.NativeErrorCode
    $cimStatus = switch ($cimNativeCode) { 5 { 'InvalidClass' } 6 { 'NotFound' } default { 'unknown' } }
    $cimDiagnostic = @(& { Write-CvrRuntimeIdentityDiagnostic -Stage 'query' -ErrorRecord $cimDiagnosticError } 6>&1)
    if ($cimStatus -ceq 'unknown' -or $cimDiagnostic.Count -ne 1 -or
        [string]$cimDiagnostic[0] -notmatch ("^STCVRC_HOST_IDENTITY_DIAGNOSTIC stage=query category=cim status={0} nativeCode={1} hresult=(?:unknown|[0-9A-F]{{8}})$" -f $cimStatus,$cimNativeCode) -or
        ([string]$cimDiagnostic[0]).Contains('STCVRC_Issue135_MissingClass')) { throw 'identity-cim-fixture-redaction' }
    Write-Host 'STCVRC_CASE issue=135 case=identity-cim-native-code result=PASS redacted=True'

    $imagePath = Join-Path $env:SystemRoot 'System32\fixture.exe'
    $imageOtherPath = Join-Path $env:SystemRoot 'System32\other.exe'
    $imageGood = [PSCustomObject]@{ Name='fixture.exe'; ExecutablePath=$imagePath }
    $imageCases = @(
        @{ Rows=@(); Flags='False,False,False,False,False,False' }
        @{ Rows=@($imageGood,$imageGood); Flags='False,False,False,False,False,False' }
        @{ Rows=@([PSCustomObject]@{ Name='other.exe'; ExecutablePath=$imagePath }); Flags='False,True,False,True,False,False' }
        @{ Rows=@([PSCustomObject]@{ Name='fixture.exe'; ExecutablePath='' }); Flags='False,True,True,False,False,False' }
        @{ Rows=@([PSCustomObject]@{ Name='fixture.exe'; ExecutablePath=$imageOtherPath }); Flags='False,True,True,True,True,False' }
        @{ Rows=@($imageGood); Flags='True,True,True,True,True,True' }
    )
    foreach ($imageCase in $imageCases) {
        $imageEvidence = Get-CvrRuntimeProbeImageEvidence -Rows $imageCase.Rows -ExpectedName 'fixture.exe' -CanonicalPath $imagePath
        $flags = @($imageEvidence.Valid,$imageEvidence.CountMatches,$imageEvidence.NameMatches,$imageEvidence.PathPresent,$imageEvidence.PathChecked,$imageEvidence.PathMatches) -join ','
        if ($flags -cne $imageCase.Flags) { throw 'identity-image-evidence-contract' }
    }
    $imageDiagnostic = [Collections.Generic.List[string]]::new()
    $imageRefused = $false
    try {
        & {
            function Get-CimInstance {
                if ($args -contains '-Filter' -or $args -contains '-Property') { throw 'unexpected-process-projection' }
                [PSCustomObject]@{ ProcessId=[int]2; Name='fixture.exe'; ExecutablePath=$imagePath }
                [PSCustomObject]@{ ProcessId=[int]1; Name='other.exe'; ExecutablePath=$imagePath }
            }
            Assert-CvrRuntimeProbeProcess -Expected $diagnosticExpected -CanonicalPath $imagePath -ExpectedOwnerSid 'S-1-0-0' -IdentityTrace
        } 6>&1 | ForEach-Object { $imageDiagnostic.Add([string]$_) }
    } catch { $imageRefused = $_.Exception.Message -ceq 'CVR_RUNTIME_PROBE:process-identity' }
    if (-not $imageRefused -or $imageDiagnostic.Count -ne 2 -or
        $imageDiagnostic[0] -cne 'STCVRC_HOST_IMAGE_EVIDENCE countMatches=True nameMatches=False pathPresent=True pathChecked=False pathMatches=False' -or
        $imageDiagnostic[1] -notmatch '^STCVRC_HOST_IDENTITY_DIAGNOSTIC stage=image category=probe status=unknown nativeCode=unknown hresult=(?:unknown|[0-9A-F]{8})$' -or
        ($imageDiagnostic -join ' ').Contains($imagePath)) { throw 'identity-image-diagnostic-redaction' }
    Write-Host 'STCVRC_CASE issue=135 case=identity-image-diagnostic result=PASS cases=6 redacted=True'

    $phase = 'snapshot-tuple-diagnostic'
    $time = [DateTime]::UtcNow
    $one = [PSCustomObject]@{ ExecutablePath='present'; CreationDate=$time }
    $noPath = [PSCustomObject]@{ ExecutablePath=''; CreationDate=$time.AddSeconds(-1) }
    $cases = @(
        @{ Rows=@(); Count='zero'; Path='unknown'; Creation='unknown'; Exited=$false; Root='alive' }
        @{ Rows=@($one); Count='one'; Path='present'; Creation='same'; Exited=$false; Root='alive' }
        @{ Rows=@($noPath); Count='one'; Path='absent'; Creation='different'; Exited=$true; Root='exited' }
        @{ Rows=@($one,$noPath); Count='many'; Path='unknown'; Creation='unknown'; Exited=$false; Root='alive' }
    )
    foreach ($case in $cases) {
        & {
            function Get-CvrNativeJobProcessIdSnapshot {
                param($NativeProcess)
                return [PSCustomObject]@{
                    RootProcessId=[uint32]1; RootExited=$NativeProcess.Exited
                    Complete=$true; Stable=$true; ProcessIds=[uint32[]]@(1)
                }
            }
            $tuple = Get-CvrRuntimeProbeSnapshotTuple -Rows @($case.Rows) -FirstCreationUtc $time -NativeProcess $case -ExpectedProcessId 1
            if ($tuple.Count -cne $case.Count -or $tuple.Path -cne $case.Path -or
                $tuple.Creation -cne $case.Creation -or $tuple.JobRoot -cne $case.Root) { throw 'snapshot-tuple-contract' }
        }
    }
    $unknownTuple = Get-CvrRuntimeProbeSnapshotTuple -Rows @([PSCustomObject]@{ ExecutablePath=''; CreationDate=$null }) -FirstCreationUtc $time
    if ($unknownTuple.Path -cne 'absent' -or $unknownTuple.Creation -cne 'unknown' -or $unknownTuple.JobRoot -cne 'unknown') {
        throw 'snapshot-tuple-unknown'
    }
    $tupleLines = [Collections.Generic.List[string]]::new()
    $tupleRefused = $false
    try {
        & {
            function Get-CimInstance {
                [PSCustomObject]@{ ProcessId=[int]1; Name='fixture.exe'; ExecutablePath=''; CreationDate=$time }
            }
            function Get-CvrNativeJobProcessIdSnapshot {
                [PSCustomObject]@{ RootProcessId=[uint32]1; RootExited=$false; Complete=$true; Stable=$true; ProcessIds=[uint32[]]@(1) }
            }
            Assert-CvrRuntimeProbeProcess -Expected $diagnosticExpected -CanonicalPath $diagnosticPath -ExpectedOwnerSid 'S-1-0-0' -IdentityTrace -DiagnosticFirstCreationUtc $time -DiagnosticJob ([PSCustomObject]@{})
        } 6>&1 | ForEach-Object { $tupleLines.Add([string]$_) }
    } catch { $tupleRefused = $_.Exception.Message -ceq 'CVR_RUNTIME_PROBE:process-identity' }
    if (-not $tupleRefused -or $tupleLines.Count -ne 3 -or
        $tupleLines[0] -cne 'STCVRC_HOST_SNAPSHOT_TUPLE count=one path=absent creation=same jobRoot=alive') { throw 'snapshot-tuple-refusal' }
    Write-Host 'STCVRC_CASE issue=135 case=snapshot-tuple-diagnostic result=PASS cases=6 redacted=True'

    $phase = 'owner-not-found-diagnostic'
    $diagnosticSelf = [Diagnostics.Process]::GetCurrentProcess()
    try {
        $record = [PSCustomObject]@{ ProcessId=$diagnosticSelf.Id; CreationDate=$diagnosticSelf.StartTime.ToUniversalTime() }
        if ((Get-CvrRuntimeProbeOwnerProcessState -ProcessRecord $record) -cne 'time-close') { throw 'owner-state-live' }
        $record.CreationDate = $record.CreationDate.AddSeconds(-10)
        if ((Get-CvrRuntimeProbeOwnerProcessState -ProcessRecord $record) -cne 'time-different') { throw 'owner-state-time' }
        $record.CreationDate = $null
        if ((Get-CvrRuntimeProbeOwnerProcessState -ProcessRecord $record) -cne 'unknown') { throw 'owner-state-unknown' }
    } finally { $diagnosticSelf.Dispose() }
    Write-Host 'STCVRC_CASE issue=135 case=owner-not-found-diagnostic result=PASS live=True different=True unknown=True'

    $phase = 'full-process-snapshot-identity'
    $self = [Diagnostics.Process]::GetCurrentProcess()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $selfPath = [IO.Path]::GetFullPath($self.MainModule.FileName)
    $hadSelfHandle = $script:cvrRuntimeProbeTargetHandles.ContainsKey($selfPath)
    try {
        $selfExpected = [PSCustomObject]@{
            processId=[int]$self.Id; imagePath=$selfPath; imageName=[IO.Path]::GetFileName($selfPath)
            sha256=(Get-FileHash -LiteralPath $selfPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            aclSha256=(Get-CvrRuntimeProbeAclSha -Path $selfPath)
        }
        $selfEvidence = Assert-CvrRuntimeProbeProcess -Expected $selfExpected -CanonicalPath $selfPath -ExpectedOwnerSid $identity.User.Value
        if ($selfEvidence.ProcessId -ne $self.Id -or $selfEvidence.ImagePath -cne $selfPath -or
            $selfEvidence.Sha256 -cne $selfExpected.sha256 -or $selfEvidence.AclSha256 -cne $selfExpected.aclSha256 -or
            $selfEvidence.OwnerSid -cne $identity.User.Value) { throw 'full-process-snapshot-identity' }
    } finally {
        if (-not $hadSelfHandle -and $script:cvrRuntimeProbeTargetHandles.ContainsKey($selfPath)) {
            $script:cvrRuntimeProbeTargetHandles[$selfPath].Dispose()
            $script:cvrRuntimeProbeTargetHandles.Remove($selfPath)
        }
        $identity.Dispose()
        $self.Dispose()
    }
    foreach ($copies in @(0,2)) {
        $selectionLines = [Collections.Generic.List[string]]::new()
        $selectionRefused = $false
        try {
            & {
                function Get-CimInstance {
                    if ($args -contains '-Filter' -or $args -contains '-Property') { throw 'unexpected-process-projection' }
                    [PSCustomObject]@{ ProcessId=[int]2; Name='fixture.exe'; ExecutablePath=$diagnosticPath }
                    for ($i=0; $i -lt $copies; $i++) {
                        [PSCustomObject]@{ ProcessId=[int]1; Name='fixture.exe'; ExecutablePath=$diagnosticPath }
                    }
                }
                Assert-CvrRuntimeProbeProcess -Expected $diagnosticExpected -CanonicalPath $diagnosticPath -ExpectedOwnerSid 'S-1-0-0' -IdentityTrace
            } 6>&1 | ForEach-Object { $selectionLines.Add([string]$_) }
        } catch { $selectionRefused = $_.Exception.Message -ceq 'CVR_RUNTIME_PROBE:process-identity' }
        if (-not $selectionRefused -or $selectionLines.Count -ne 2 -or
            $selectionLines[0] -cne 'STCVRC_HOST_IMAGE_EVIDENCE countMatches=False nameMatches=False pathPresent=False pathChecked=False pathMatches=False') {
            throw 'full-process-snapshot-count-refusal'
        }
    }
    Write-Host 'STCVRC_CASE issue=135 case=full-process-snapshot result=PASS self=True missingRefused=True duplicateRefused=True'

    $phase = 'job-identity-guard'
    $snapshotGuard = [PSCustomObject]@{
        original=(Get-Item -LiteralPath 'Function:\Get-CvrNativeJobProcessIdSnapshot' -ErrorAction Stop).ScriptBlock
        calls=0
    }
    $extraMember = {
        param($NativeProcess)
        $snapshotGuard.calls++
        return [PSCustomObject]@{ Complete=$true; Stable=$true; RootExited=$false; RootProcessId=[uint32]1; ProcessIds=[uint32[]]@(1,2); FailureReason='none' }
    }.GetNewClosure()
    $extraRefused = $false
    Set-Item -LiteralPath 'Function:\Get-CvrNativeJobProcessIdSnapshot' -Value $extraMember -Force -ErrorAction Stop
    try {
        $null = Get-CvrIdleHostExerciseProcessIdentity -NativeProcess ([PSCustomObject]@{}) -Path 'unused' -Sha256 ('0' * 64) -LaunchStartedUtc ([DateTime]::UtcNow) -ExpectedOwnerSid 'S-1-0-0'
    } catch {
        $extraRefused = $_.Exception.GetBaseException().Message -ceq 'Host exercise process job identity is ambiguous.'
    } finally {
        Set-Item -LiteralPath 'Function:\Get-CvrNativeJobProcessIdSnapshot' -Value $snapshotGuard.original -Force -ErrorAction Stop
    }
    if (-not $extraRefused -or $snapshotGuard.calls -ne 1) { throw 'extra-job-member-accepted-or-retried' }
    Write-Host 'STCVRC_CASE issue=135 case=stable-extra-job-member-refused result=PASS samples=1 action=not-run'
    $phase = 'system-console-identity'
    $testStarted = [DateTime]::UtcNow.AddSeconds(-1)
    $testConhostPath = Join-Path ([Environment]::SystemDirectory) 'conhost.exe'
    $testJob = [PSCustomObject]@{ RootProcessId=[uint32]1; StartedUtc=$testStarted }
    $testNative = [PSCustomObject]@{ Role='fixture-server'; Job=$testJob }
    $testSnapshot = [PSCustomObject]@{ Complete=$true; Stable=$true; RootExited=$false; RootProcessId=[uint32]1; ProcessIds=[uint32[]]@(1,2) }
    foreach ($case in @('valid','parent','path','owner','role','changed-job')) {
        $testRow = [PSCustomObject]@{
            ProcessId=[uint32]2; ParentProcessId=[uint32]1; Name='conhost.exe'
            ExecutablePath=$testConhostPath; CreationUtc=$testStarted.AddMilliseconds(10)
        }
        $testOwner = 'S-1-0-0'
        $testNative.Role = 'fixture-server'
        $testAfter = $testSnapshot
        switch ($case) {
            'parent' { $testRow.ParentProcessId = [uint32]3 }
            'path' { $testRow.ExecutablePath = Join-Path ([Environment]::SystemDirectory) 'other.exe' }
            'owner' { $testOwner = 'S-1-0-1' }
            'role' { $testNative.Role = 'fixture-helper' }
            'changed-job' { $testAfter = [PSCustomObject]@{ Complete=$true; Stable=$true; RootExited=$false; RootProcessId=[uint32]1; ProcessIds=[uint32[]]@(1,3) } }
        }
        $accepted = $false
        try {
            & {
                function Get-CvrRuntimeProcessSnapshot { $testRow }
                function Get-CvrRuntimeProcessOwnerSid { param($Process) $testOwner }
                function Get-CvrNativeJobProcessIdSnapshot { param($NativeProcess) $testAfter }
                $proof = Get-CvrIdleHostExerciseConhostIdentity -NativeProcess $testNative -Snapshot $testSnapshot -ExpectedOwnerSid 'S-1-0-0'
                if ($proof.ProcessId -ne 2 -or $proof.Sha256 -notmatch '^[0-9a-f]{64}$' -or $proof.AclSha256 -notmatch '^[0-9a-f]{64}$') { throw 'console-proof-shape' }
            }
            $accepted = $true
        } catch {
            if ($_.Exception.GetBaseException().Message -cne 'Host exercise system console identity is invalid.') { throw }
        }
        if ($accepted -ne ($case -ceq 'valid')) { throw 'console-proof-contract' }
    }
    Write-Host 'STCVRC_CASE issue=135 case=system-console-identity result=PASS cases=6'
    $phase = 'installed-baseline'
    $install = Get-InstalledCvrDirectory -ExpectedVersion '2.5.8'
    $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    if ([IO.Path]::GetFullPath($env:ProgramData) -ine [IO.Path]::GetFullPath($programData)) { throw 'program-data' }
    $serviceRoot = Join-Path $programData 'clash-verge-service'
    $local = Join-Path $stagePath 'local'
    $null = Assert-CvrIdleCaptureAcl -Path $local -Directory
    $phase = 'server-startup-failure'
    Initialize-CvrRuntimeProcessContainment
    $serverTestDir = Join-Path $local ('server-startup-test-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $serverTestDir -ErrorAction Stop
    $null = Set-CvrIdleCaptureAcl -Path $serverTestDir -Directory
    $null = Assert-CvrIdleCaptureAcl -Path $serverTestDir -Directory
    $testScript = Join-Path $serverTestDir 'server.ps1'
    $testStatus = Join-Path $serverTestDir 'server.status'
    $testReady = Join-Path $serverTestDir 'listener.ready'
    $testSourceBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes((Get-CvrIdleHostServerSource))
    New-CvrIdleHostProtectedFile -Path $testScript -Bytes $testSourceBytes
    New-CvrIdleHostProtectedFile -Path $testStatus -Bytes ([Text.Encoding]::ASCII.GetBytes('not-entered'))
    $tokens = $null
    $parseErrors = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($testScript,[ref]$tokens,[ref]$parseErrors)
    if ($testSourceBytes.Length -eq 0 -or $parseErrors.Count -ne 0 -or
        (Get-CvrFileSha256 -LiteralPath $testScript) -cne (Get-CvrRuntimeProbeSha256 -Bytes $testSourceBytes)) {
        throw 'server-startup-script-contract'
    }
    $testListener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $testJob = $null
    $testStopped = $true
    $testExit = 'unknown'
    $testStage = 'unknown'
    $testReadyPresent = $false
    try {
        $testListener.Server.ExclusiveAddressUse = $true
        $testListener.Start()
        $testPort = [int]$testListener.LocalEndpoint.Port
        $testPowerShell = [IO.Path]::GetFullPath((Join-Path $PSHOME 'powershell.exe'))
        $testSha = (Get-FileHash -LiteralPath $testPowerShell -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $testWatch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $testJob = Start-CvrNativeJobProcess -Role 'fixture-server' -FilePath $testPowerShell -ExpectedSha256 $testSha -ArgumentList @(
                '-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$testScript,
                '-Port',[string]$testPort,'-Challenge',([Guid]::NewGuid().ToString('N')),'-HostName','fixture.invalid',
                '-BodyBase64','WA==','-ReadyPath',$testReady,'-StatusPath',$testStatus
            ) -WorkingDirectory $serverTestDir -DeadlineWatch $testWatch -DeadlineMilliseconds 15000 -CleanupTimeoutMilliseconds 10000
            $testStopped = $false
        } catch {
            $testStopped = $_.Exception -is [Stcvrc.CvrNativeProcessException] -and [bool]$_.Exception.TreeStopped
            throw
        }
        while ($testWatch.ElapsedMilliseconds -lt 10000) {
            $testSnapshot = Get-CvrNativeJobProcessSnapshot -NativeProcess $testJob
            if ($testSnapshot.RootExited) {
                if ($testSnapshot.HasExitCode) { $testExit = [string][int]$testSnapshot.ExitCode }
                break
            }
            Start-Sleep -Milliseconds 50
        }
    } finally {
        if ($testJob) {
            try { $testStop = Stop-CvrNativeProcessTree -NativeProcess $testJob; $testStopped = [bool]$testStop.confirmed }
            catch { $testStopped = $false }
        }
        $testListener.Stop()
        if ($testStopped) {
            $testStage = Read-CvrIdleHostServerStatus -Path $testStatus
            $testReadyPresent = Test-Path -LiteralPath $testReady -PathType Leaf
            Remove-Item -LiteralPath $serverTestDir -Recurse -Force -ErrorAction Stop
        } else { Set-CvrRuntimeStopUnconfirmed }
    }
    Write-Host ('STCVRC_CASE issue=135 case=server-startup-failure exitCode={0} stage={1} ready={2} treeStopped={3}' -f $testExit,$testStage,$testReadyPresent,$testStopped)
    if (-not $testStopped -or $testExit -cne '2' -or $testStage -cne 'failed-listen' -or $testReadyPresent) {
        throw 'server-startup-failure-contract'
    }
    $paths = [ordered]@{
        gui258 = Join-Path $install 'clash-verge.exe'
        serviceExe258 = Join-Path $serviceRoot 'bin\clash-verge-service.exe'
        programFilesCore = Join-Path $install 'verge-mihomo.exe'
        serviceCore = Join-Path $serviceRoot 'cores\verge-mihomo.exe'
    }
    $installer258 = [IO.Path]::GetFullPath([string]$env:CVR_258_INSTALLER)
    $stockFiles = @(Get-ChildItem -LiteralPath (Join-Path ([IO.Path]::GetDirectoryName($installer258)) 'extracted') -File -Recurse -ErrorAction Stop | Where-Object { $_.Name -ieq 'verge-mihomo.exe' })
    if ($stockFiles.Count -ne 1 -or (([int]$stockFiles[0].Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'stock-core-source' }
    $stockSha = Get-CvrFileSha256 -LiteralPath $stockFiles[0].FullName
    $pins = [ordered]@{
        gui258 = ([string]$env:CVR_258_GUI_SHA256).ToLowerInvariant()
        serviceExe258 = ([string]$env:CVR_258_SERVICE_SHA256).ToLowerInvariant()
        programFilesCore = $stockSha
        serviceCore = ([string]$env:CUSTOM_CORE_SHA256).ToLowerInvariant()
    }
    if ($pins.programFilesCore -ceq $pins.serviceCore -or
        $pins.serviceCore -cne ([string]$env:CUSTOM_CORE_SHA256).ToLowerInvariant()) { throw 'split-core-pin' }
    $payload = [ordered]@{
        candidateCore = 'payload/verge-mihomo.exe'
        updateInstaller = 'payload/Clash.Verge_2.5.10_x64-setup.exe'
        updateHelper = 'payload/cvr-2.5.10/clash-verge-service-install.exe'
        recoveryInstaller = 'payload/Clash.Verge_2.5.8_x64-setup.exe'
        recoveryHelper = 'payload/cvr-2.5.8/clash-verge-service-install.exe'
    }
    foreach ($name in $payload.Keys) {
        $relative = [string]$payload[$name]
        $entries = @($manifest.files | Where-Object { [string]$_.path -ceq $relative })
        if ($entries.Count -ne 1) { throw 'payload-entry' }
        $paths[$name] = Join-Path $stagePath ($relative.Replace('/', '\'))
        $pins[$name] = ([string]$entries[0].sha256).ToLowerInvariant()
    }
    foreach ($name in $paths.Keys) {
        if ([string]$pins[$name] -notmatch '^[0-9a-f]{64}$' -or
            (Get-CvrFileSha256 -LiteralPath $paths[$name]) -cne [string]$pins[$name]) { throw 'baseline-pin' }
    }
    if ($pins.candidateCore -cne ([string]$env:CUSTOM_CORE_SHA256).ToLowerInvariant()) { throw 'candidate-pin' }
    $pair = @{}
    foreach ($spec in @(
        [PSCustomObject]@{ name='programFiles'; pin='programFilesCore'; label='program-files'; role='Program Files' },
        [PSCustomObject]@{ name='service'; pin='serviceCore'; label='service'; role='service' }
    )) {
        $path = [IO.Path]::GetFullPath([string]$paths[$spec.pin])
        $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
        $backup = Save-CvrCorePreimageBackup -Root $local -Label $spec.label -SourcePath $path -ExpectedSha256 $pins[$spec.pin]
        $pair[$spec.name] = [PSCustomObject]@{
            role=$spec.role; path=$path; pathPin=$path; sha256=$pins[$spec.pin]; sddl=$acl.Sddl
            acl=[PSCustomObject]@{ Sddl=$acl.Sddl }
            backup=$backup.backup; backupPathPin=$backup.backupPathPin; backupRoot=$backup.backupRoot
            backupSddl=$backup.backupSddl; backupDirectorySddl=$backup.backupDirectorySddl
        }
    }
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $identity = [Guid]::NewGuid().ToString('N')
    $seed = [ordered]@{
        Capture = [ordered]@{
            targetIdentity=$identity; installDirectory=$install; guiSha256=$pins.gui258
            coreShouldBeRunning=[bool]$false; corePair=$pair; pinnedFiles=$paths
        }
        ExpectedTargetIdentity=$identity
        ExpectedPins=$pins
        Observer=[ordered]@{
            ExpectedOwnerSid=$owner
            ExpectedSessionId=[int][Diagnostics.Process]::GetCurrentProcess().SessionId
            ExpectedServiceAccountSid='S-1-5-18'
        }
    }
    $seedPath = Join-Path $local 'capture-seed.json'
    $stream = [IO.File]::Open($seedPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $stream.Dispose()
    $null = Set-CvrIdleCaptureAcl -Path $seedPath
    [IO.File]::WriteAllText($seedPath, (ConvertTo-Json -InputObject $seed -Depth 16 -Compress), [Text.UTF8Encoding]::new($false))
    $beforeCaptures = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'capture-idle-*' | ForEach-Object { $_.FullName })
    $beforePlans = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'prepared-idle-*' | ForEach-Object { $_.FullName })
    $beforePreflights = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'preflight-idle-*' | ForEach-Object { $_.FullName })

    $phase = 'capture-plan-preflight'
    $tracePath = Join-Path $local ('capture-phase-' + [Guid]::NewGuid().ToString('N') + '.txt')
    $stream = [IO.File]::Open($tracePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $stream.Dispose()
    $null = Set-CvrIdleCaptureAcl -Path $tracePath
    $previousTrace = $env:STCVRC_TEST_CAPTURE_PHASE_PATH
    $captureJob = $null
    $captureTreeStopped = $false
    $captureFailure = $null
    try {
        Initialize-CvrRuntimeProcessContainment
        $powershell51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $operator = Join-Path $networkLabRoot 'windows_idle_capture_operator.ps1'
        $env:STCVRC_TEST_CAPTURE_PHASE_PATH = $tracePath
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $captureJob = Start-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $powershell51 -ExpectedSha256 (Get-CvrFileSha256 -LiteralPath $powershell51) -ArgumentList @(
            '-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$operator,
            '-StageRoot',$stagePath,'-ExpectedPackageManifestSha256',$stageManifestSha256,'-RequestPath',$seedPath,'-TimeoutSeconds','30'
        ) -WorkingDirectory $stagePath -DeadlineWatch $watch -DeadlineMilliseconds 45000 -CleanupTimeoutMilliseconds 10000
        $null = Complete-CvrNativeJobProcess -NativeProcess $captureJob -OperationTimeoutMilliseconds 45000
    } catch {
        $captureFailure = $_
        if (-not $captureJob -and $_.Exception -is [Stcvrc.CvrNativeProcessException]) {
            $captureTreeStopped = [bool]$_.Exception.TreeStopped
        }
    } finally {
        if ($captureJob) {
            $cleanup = Stop-CvrNativeProcessTree -NativeProcess $captureJob
            $captureTreeStopped = [bool]$cleanup.confirmed
        }
        if ($null -eq $previousTrace) { Remove-Item Env:STCVRC_TEST_CAPTURE_PHASE_PATH -ErrorAction SilentlyContinue }
        else { $env:STCVRC_TEST_CAPTURE_PHASE_PATH = $previousTrace }
    }
    if (-not $captureTreeStopped) {
        Set-CvrRuntimeStopUnconfirmed
        throw 'Capture process tree stop was not confirmed; protected evidence retained.'
    }
    if ($captureFailure) {
        $traceDirectories = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'preflight-idle-*' -ErrorAction Stop | Where-Object { $_.FullName -notin $beforePreflights })
        $traceFiles = @([PSCustomObject]@{ role='operator'; path=$tracePath })
        if ($traceDirectories.Count -eq 1 -and $traceDirectories[0].Name -cmatch '^preflight-idle-[0-9a-f]{32}$') {
            $null = Assert-CvrIdleCaptureAcl -Path $traceDirectories[0].FullName -Directory
            $workerTrace = Join-Path $traceDirectories[0].FullName 'worker-phase.txt'
            if (Test-Path -LiteralPath $workerTrace -PathType Leaf) {
                $traceFiles += [PSCustomObject]@{ role='worker'; path=$workerTrace }
            }
        }
        foreach ($traceFile in $traceFiles) {
            $null = Assert-CvrIdleCaptureAcl -Path $traceFile.path
            if ((Get-Item -LiteralPath $traceFile.path -Force -ErrorAction Stop).Length -gt 65536) { continue }
            $records = @(Get-CaptureOperatorPhaseRecords -Path $traceFile.path)
            foreach ($record in @($records | Select-Object -Last 8)) {
                Write-Host ('STCVRC_STAGE_CAPTURE_PHASE role={0} phase={1} elapsed_ms={2}' -f $traceFile.role,$record.Phase,$record.Milliseconds)
            }
        }
        throw $captureFailure
    }
    $null = Assert-CvrIdleCaptureAcl -Path $tracePath
    Remove-Item -LiteralPath $tracePath -Force -ErrorAction Stop
    $captures = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'capture-idle-*' | Where-Object { $_.FullName -notin $beforeCaptures })
    $plans = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'prepared-idle-*' | Where-Object { $_.FullName -notin $beforePlans })
    $preflights = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'preflight-idle-*' | Where-Object { $_.FullName -notin $beforePreflights })
    if ($captures.Count -ne 1 -or $plans.Count -ne 1 -or $preflights.Count -ne 1 -or
        $preflights[0].Name -cnotmatch '^preflight-idle-[0-9a-f]{32}$') { throw 'handoff-count' }
    foreach ($directory in @($captures[0],$plans[0],$preflights[0])) { $null = Assert-CvrIdleCaptureAcl -Path $directory.FullName -Directory }
    $capturePath = Join-Path $captures[0].FullName 'capture.json'
    $planPath = Join-Path $plans[0].FullName 'plan.json'
    $preflightPath = Join-Path $preflights[0].FullName 'result.json'
    foreach ($path in @($capturePath,$planPath,$preflightPath)) { $null = Assert-CvrIdleCaptureAcl -Path $path }
    if ((Get-Item -LiteralPath $preflightPath -Force -ErrorAction Stop).Length -gt 4096) { throw 'preflight-size' }
    $result = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($preflightPath, [Text.UTF8Encoding]::new($false,$true)))
    if ($result.result -cne 'PASS' -or $result.exitCode -isnot [int] -or $result.exitCode -ne 0 -or
        $result.childExitCode -isnot [int] -or $result.childExitCode -ne 0 -or
        $result.childStopped -isnot [bool] -or -not $result.childStopped -or
        $result.timedOut -isnot [bool] -or $result.timedOut -or
        [string]$result.sourceManifestSha256 -cne $stageManifestSha256.ToLowerInvariant() -or
        [string]$result.receiptId -cne $preflights[0].Name.Substring('preflight-idle-'.Length) -or
        [string]$result.planSha256 -notmatch '^[0-9a-f]{64}$' -or
        (Get-CvrFileSha256 -LiteralPath $planPath) -cne [string]$result.planSha256) { throw 'preflight-binding' }
    $receipt = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($capturePath, [Text.UTF8Encoding]::new($false,$true)))
    $capture = ConvertTo-CvrIdleTransactionCapture -Receipt $receipt
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    if ([string]$capture.corePair.programFiles.sha256 -cne $pins.programFilesCore -or
        [string]$capture.corePair.service.sha256 -cne $pins.serviceCore -or
        [int]$capture.rollbackState.observer.serviceProcessId -le 0) { throw 'capture-identity' }
    $arguments = @{
        CaptureReceiptPath=$capturePath; PlanPath=$planPath; PreflightReceiptPath=$preflightPath
        ExpectedPlanSha256=[string]$result.planSha256; ExpectedStageRoot=$stagePath
        ExpectedPackageManifestSha256=$stageManifestSha256; ExpectedTargetIdentity=$identity
        ExpectedPins=$pins; ExpectedCandidateGuiSha256=([string]$env:CVR_2510_GUI_SHA256).ToLowerInvariant()
        ExpectedCandidateServiceExeSha256=([string]$env:CVR_2510_SERVICE_SHA256).ToLowerInvariant()
    }
    $wrongSlot = ConvertTo-CvrIdleTransactionCapture -Receipt $receipt
    $wrongSlot.corePair.service.path = Join-Path $local 'verge-mihomo.exe'
    $slotRefused = $false
    try { $null = Assert-CvrIdleInstalledCoreSlots -Capture $wrongSlot } catch {
        $slotRefused = $_.Exception.GetBaseException().Message -ceq 'Installed CVR core slots do not match the registered installation.'
    }
    if (-not $slotRefused) { throw 'wrong-core-slot-accepted' }
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 refused core slot'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 refused core slot'
    $junction = Join-Path $local ('reparse-test-' + [Guid]::NewGuid().ToString('N'))
    $junctionCreated = $false
    $junctionRefused = $false
    try {
        $null = New-Item -ItemType Junction -Path $junction -Target $local -ErrorAction Stop
        $junctionCreated = $true
        try { $null = Assert-CvrRuntimeProbeNoReparsePath -Path (Join-Path $junction 'capture-seed.json') }
        catch { $junctionRefused = $_.Exception.GetBaseException().Message -ceq 'CVR_RUNTIME_PROBE:process-identity' }
        if (-not $junctionRefused) { throw 'junction-accepted' }
    } finally {
        if ($junctionCreated) { [IO.Directory]::Delete($junction) }
    }
    if (Test-Path -LiteralPath $junction) { throw 'junction-retained' }
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 refused junction'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 refused junction'
    Write-Host 'STCVRC_CASE issue=135 case=reparse-refused result=PASS action=not-run'
    Write-Host 'STCVRC_CASE issue=135 case=wrong-core-slot result=PASS action=not-run'
    $phase = 'invalid-plan'
    $invalid = @{}; foreach ($key in $arguments.Keys) { $invalid[$key] = $arguments[$key] }
    $invalid.ExpectedPlanSha256 = if ($result.planSha256 -ceq ('0' * 64)) { '1' * 64 } else { '0' * 64 }
    $refusal = $null
    try { $null = Invoke-CvrIdlePreflightTargetAcceptance @invalid } catch { $refusal = $_.Exception.GetBaseException() }
    if (-not $refusal -or $refusal.Message -cne 'Idle handoff Plan or stage pin mismatch.') { throw 'invalid-plan-accepted' }
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 refused plan'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 refused plan'
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    $fresh = Get-CvrIdleOperatorFreshObservation -Capture $capture -ExpectedPins $pins
    $null = Assert-CvrIdleFreshObservation -Capture $capture -Fresh $fresh

    $phase = 'apply-recover'
    $exerciseFunction = Get-Item -LiteralPath 'Function:\Invoke-CvrIdleHostCoreExercise' -ErrorAction Stop
    $savedExercise = $exerciseFunction.ScriptBlock
    if ([IO.Path]::GetFullPath([string]$savedExercise.File) -ine [IO.Path]::GetFullPath((Join-Path $networkLabRoot 'windows_idle_target_runtime.ps1'))) { throw 'stage-exercise-binding' }
    $shadowState = [PSCustomObject]@{ invoked=[bool]$false }
    $shadow = { $shadowState.invoked = $true; throw 'Caller shadow must not execute.' }.GetNewClosure()
    Set-Item -LiteralPath 'Function:\Invoke-CvrIdleHostCoreExercise' -Value $shadow -Force -ErrorAction Stop
    try { $applied = Invoke-CvrIdlePreflightTargetAcceptance @arguments }
    finally { Set-Item -LiteralPath 'Function:\Invoke-CvrIdleHostCoreExercise' -Value $savedExercise -Force -ErrorAction Stop }
    if ($shadowState.invoked) { throw 'caller-shadow-invoked' }
    if ($applied.status -cne 'PASS' -or $applied.actionErrorType -or $applied.restoreErrorType) {
        $safe = foreach ($name in @('status','actionErrorType','actionFailurePhase','actionFailureStep','restoreErrorType','restoreFailurePhase','restoreFailureStep')) {
            $value = [string]$applied.$name
            if ($value -cnotmatch '^[A-Za-z][A-Za-z0-9_-]{0,63}$') { $value = 'unknown' }
            '{0}={1}' -f $name,$value
        }
        Write-Host ('STCVRC_STAGE_APPLY_STATUS ' + ($safe -join ' '))
        throw 'apply-result'
    }
    foreach ($entry in @(
        [PSCustomObject]@{ phase='candidate'; receipt=$applied.candidateTrafficVerification; sha=$pins.candidateCore },
        [PSCustomObject]@{ phase='recovery'; receipt=$applied.recoveryTrafficVerification; sha=$pins.serviceCore }
    )) {
        $r = $entry.receipt
        if ($r.status -cne 'PASS' -or $r.phase -cne $entry.phase -or $r.coreSha256 -cne $entry.sha -or
            $r.challenge -notmatch '^[0-9a-f]{32}$' -or [int]$r.coreProcessId -le 0 -or
            $r.tunEnabled -isnot [bool] -or $r.tunEnabled -or $r.cleanupConfirmed -isnot [bool] -or -not $r.cleanupConfirmed -or
            @($r.protocols | Where-Object { $_ -cin @('dns','http') }).Count -ne 2) { throw 'traffic-receipt' }
    }
    if ($applied.status -cne 'PASS' -or $applied.actionErrorType -or $applied.restoreErrorType) { throw 'apply-result' }
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 restored'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 restored'
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    $fresh = Get-CvrIdleOperatorFreshObservation -Capture $capture -ExpectedPins $pins
    $null = Assert-CvrIdleFreshObservation -Capture $capture -Fresh $fresh

    $runtimePath = [IO.Path]::GetFullPath((Join-Path $networkLabRoot 'windows_idle_target_runtime.ps1'))
    $exercise = @(Get-Command -Name Invoke-CvrIdleHostCoreExercise -CommandType Function -All | Where-Object {
        $_.ScriptBlock.File -and [IO.Path]::GetFullPath([string]$_.ScriptBlock.File) -ieq $runtimePath
    })
    if ($exercise.Count -ne 1) { throw 'stage-exercise-binding' }
    $context = [PSCustomObject]@{ Capture=$capture; ExpectedPins=$pins; StageRoot=$stagePath; SourceManifestSha256=$stageManifestSha256 }
    $challenge = [Guid]::NewGuid().ToString('N')
    $started = [DateTime]::UtcNow
    $control = & $exercise[0].ScriptBlock -Context $context -Phase recovery -Challenge $challenge
    $completed = [DateTime]::UtcNow
    $null = Assert-CvrIdleCoreExerciseReceipt -Verification $control -Context $context -Phase recovery -Challenge $challenge -StartedUtc $started -CompletedUtc $completed
    foreach ($mismatch in @('challenge','owner')) {
        $copy = [ordered]@{}
        foreach ($property in $control.PSObject.Properties) { $copy[$property.Name] = $property.Value }
        if ($mismatch -ceq 'challenge') {
            $copy.challenge = if ($challenge -ceq ('0' * 32)) { '1' * 32 } else { '0' * 32 }
        } else {
            $core = [ordered]@{}
            foreach ($property in $control.coreProcess.PSObject.Properties) { $core[$property.Name] = $property.Value }
            $core.ownerSid = 'S-1-0-0'
            $copy.coreProcess = [PSCustomObject]$core
        }
        $refused = $false
        try {
            $null = Assert-CvrIdleCoreExerciseReceipt -Verification ([PSCustomObject]$copy) -Context $context -Phase recovery -Challenge $challenge -StartedUtc $started -CompletedUtc $completed
        } catch {
            $refused = $_.Exception.GetBaseException().Message -ceq 'Host exercise receipt does not bind the expected owner, core, challenge, probes and cleanup.'
        }
        if (-not $refused) { throw 'receipt-mismatch-accepted' }
    }
    $stopState = [PSCustomObject]@{
        original=(Get-Item -LiteralPath 'Function:\Stop-CvrNativeProcessTree' -ErrorAction Stop).ScriptBlock
        stops=[Collections.Generic.List[object]]::new()
        injected=[bool]$false
        injectedError=$null
    }
    $stopWrapper = {
        [CmdletBinding()]
        param([Parameter(Mandatory)][object]$NativeProcess,[ValidateRange(1,120000)][int]$GraceWaitMilliseconds = 1000)
        $actual = & $stopState.original -NativeProcess $NativeProcess -GraceWaitMilliseconds $GraceWaitMilliseconds
        $stopState.stops.Add([PSCustomObject]@{ role=[string]$NativeProcess.Role; confirmed=[bool]$actual.confirmed })
        if (-not $stopState.injected -and $NativeProcess.Role -ceq 'fixture-helper') {
            $stopState.injected = $true
            $stopState.injectedError = New-CvrNativeProcessException -Role 'fixture-helper' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
            return [PSCustomObject]@{ confirmed=[bool]$false; result=$actual.result; exception=$stopState.injectedError }
        }
        return $actual
    }.GetNewClosure()
    $beforeWork = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'host-exercise-*' -ErrorAction Stop | ForEach-Object { $_.FullName })
    $handoffFilter = '^(capture-idle|prepared-idle|preflight-idle)-[0-9a-f]{32}$'
    $beforeHandoffs = @(Get-ChildItem -LiteralPath $local -Directory -ErrorAction Stop | Where-Object { $_.Name -cmatch $handoffFilter } | ForEach-Object { $_.Name } | Sort-Object)
    $stopError = $null
    Set-Item -LiteralPath 'Function:\Stop-CvrNativeProcessTree' -Value $stopWrapper -Force -ErrorAction Stop
    try {
        $null = & $exercise[0].ScriptBlock -Context $context -Phase recovery -Challenge ([Guid]::NewGuid().ToString('N'))
    } catch { $stopError = $_.Exception.GetBaseException() }
    finally { Set-Item -LiteralPath 'Function:\Stop-CvrNativeProcessTree' -Value $stopState.original -Force -ErrorAction Stop }
    $blocked = $false
    try { $null = Assert-CvrRuntimeMutationAllowed } catch {
        $blocked = [string]$_.Exception.GetBaseException().Message -ceq 'CVR runtime mutation is blocked because process stop was not proven.'
    }
    $work = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'host-exercise-*' -ErrorAction Stop | Where-Object { $_.FullName -notin $beforeWork })
    $afterHandoffs = @(Get-ChildItem -LiteralPath $local -Directory -ErrorAction Stop | Where-Object { $_.Name -cmatch $handoffFilter } | ForEach-Object { $_.Name } | Sort-Object)
    if (-not $stopState.injected -or $stopState.stops.Count -ne 2 -or
        @($stopState.stops | Where-Object { -not $_.confirmed }).Count -ne 0 -or
        $stopError -isnot [Stcvrc.CvrNativeProcessException] -or
        -not [object]::ReferenceEquals($stopError,$stopState.injectedError) -or
        $stopError.Role -cne 'fixture-helper' -or $stopError.Reason -cne 'tree-stop-unconfirmed' -or
        $stopError.TreeStopped -or $stopError.TimedOut -or
        ($beforeHandoffs -join ',') -cne ($afterHandoffs -join ',') -or
        -not (Test-CvrNativeJobStopUnconfirmed -ErrorValue $stopError) -or -not $blocked -or $work.Count -ne 1 -or
        [IO.Path]::GetDirectoryName($work[0].FullName) -ine [IO.Path]::GetFullPath($local)) { throw 'typed-stop-proof' }
    $null = Assert-CvrIdleCaptureAcl -Path $work[0].FullName -Directory
    Remove-Item -LiteralPath $work[0].FullName -Recurse -Force -ErrorAction Stop
    $script:cvrRuntimeMutationBlocked = $false
    Write-Host 'STCVRC_CASE issue=135 case=typed-host-stop-failure result=PASS actualTreesStopped=true retainedWorkCleaned=true'
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 receipt refusal'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 receipt refusal'
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    $fresh = Get-CvrIdleOperatorFreshObservation -Capture $capture -ExpectedPins $pins
    $null = Assert-CvrIdleFreshObservation -Capture $capture -Fresh $fresh
    $applyPassed = $true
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
    $failureScriptName = [IO.Path]::GetFileName([string]$errorRecord.InvocationInfo.ScriptName)
    switch -CaseSensitive ($failureScriptName) {
        'test_windows_idle_staged_apply.ps1' { $fixtureFailureScriptRole = 'staged-apply-driver' }
        'test_windows_idle_preflight.ps1' { $fixtureFailureScriptRole = 'preflight-fixture' }
        'windows_idle_capture_operator.ps1' { $fixtureFailureScriptRole = 'capture-operator' }
        'windows_idle_preflight_target_operator.ps1' { $fixtureFailureScriptRole = 'target-operator' }
        'windows_idle_transaction.ps1' { $fixtureFailureScriptRole = 'idle-transaction' }
        'windows_legacy_state_transaction.ps1' { $fixtureFailureScriptRole = 'legacy-state' }
        'windows_idle_service_state.ps1' { $fixtureFailureScriptRole = 'service-state' }
        'windows_idle_runtime_probes.ps1' { $fixtureFailureScriptRole = 'runtime-probes' }
        'windows_core_preimage_paths.ps1' { $fixtureFailureScriptRole = 'core-preimage' }
        'windows_idle_baseline_guard.ps1' { $fixtureFailureScriptRole = 'baseline-guard' }
        'windows_native_waits.ps1' { $fixtureFailureScriptRole = 'native-waits' }
        default { $fixtureFailureScriptRole = 'unknown' }
    }
    $failureMessage = [string]$failure.Message
    if ($fixtureFailureType -ceq 'RuntimeException' -and
        $fixtureFailureScriptRole -ceq 'preflight-fixture' -and
        $failureMessage -cmatch "^[A-Za-z][A-Za-z0-9 .,()'_-]{0,159}$") {
        $fixtureFailureAssertion = [regex]::Replace($failureMessage, '\s+', '_')
    }
} finally {
    foreach ($handle in $driverBootstrapHandles) {
        try { $handle.Dispose() } catch { $fixtureFailureType = 'IOException' }
    }
    if ($driverStageBinding -and $driverStageBinding.OpenFiles) {
        foreach ($handle in $driverStageBinding.OpenFiles) {
            if ($handle) {
                try { $handle.Dispose() } catch { $fixtureFailureType = 'IOException' }
            }
        }
    }
}

if ($fixtureFailureType) {
    [Console]::Error.WriteLine(('CVR_ISSUE_135_FIXTURE_INVALID: phase={0} role={1} type={2} command={3} parameter={4} errorId={5} line={6} assertion={7}' -f $phase, $fixtureFailureScriptRole, $fixtureFailureType, $fixtureFailureCommand, $fixtureFailureParameter, $fixtureFailureErrorId, $fixtureFailureLine, $fixtureFailureAssertion))
    exit 2
}
if ($applyPassed) {
    [Console]::Error.WriteLine('CVR_ISSUE_135_PASS: same-stage candidate traffic, pinned recovery, and exact idle rollback verified.')
    exit 0
}
[Console]::Error.WriteLine('CVR_ISSUE_135_FIXTURE_INVALID: verified-stage-apply result was not classified.')
exit 2
