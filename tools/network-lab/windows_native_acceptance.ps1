param(
    [ValidateSet('seed','exercise','recovery')][string]$Phase = 'exercise',
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedProgramFilesCoreSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedServiceCoreSha256,
    [string]$RecoveryServiceCorePreimagePath
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Assert-CvrNativeAcceptanceRunnerScope {
    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_REPOSITORY -ne 'smart-tinker/stcvrc') {
        throw 'Native acceptance is restricted to the disposable public STCVRC GitHub runner.'
    }
}
Assert-CvrNativeAcceptanceRunnerScope
if (-not $env:PR_SOURCE -or -not $env:CUSTOM_CORE -or -not $env:CVR_258_GUI_SHA256 -or -not $env:CVR_2510_GUI_SHA256) { throw 'The exact PR source, fresh custom core, or pinned CVR GUI SHA is missing.' }
if (-not $env:STCVRC_NATIVE_PORT_PLAN) { throw 'The shared native DNS port plan is missing.' }
$nativeWaitScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_native_waits.ps1'
if (-not (Test-Path -LiteralPath $nativeWaitScript -PathType Leaf)) { throw 'Bounded native wait helper is missing.' }
. $nativeWaitScript

$portPlanScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_native_port_plan.ps1'
if (-not (Test-Path -LiteralPath $portPlanScript -PathType Leaf)) { throw 'The native DNS port-plan helper is missing.' }
. $portPlanScript
$udpFixturePortsScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_native_udp_ports.py'
if (-not (Test-Path -LiteralPath $udpFixturePortsScript -PathType Leaf)) { throw 'The native UDP fixture-port helper is missing.' }
$env:STCVRC_NATIVE_UDP_PORTS_SCRIPT = $udpFixturePortsScript
$corePreimageScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_core_preimage_paths.ps1'
if (-not (Test-Path -LiteralPath $corePreimageScript -PathType Leaf)) { throw 'The native core preimage helper is missing.' }
. $corePreimageScript
$sshCleanupScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_ssh_fixture_cleanup.ps1'
if (-not (Test-Path -LiteralPath $sshCleanupScript -PathType Leaf)) { throw 'The SSH fixture cleanup helper is missing.' }
. $sshCleanupScript
$idleServiceStateScript = Join-Path $env:PR_SOURCE 'tools\network-lab\windows_idle_service_state.ps1'
if (-not (Test-Path -LiteralPath $idleServiceStateScript -PathType Leaf)) { throw 'The strict idle-service state reader is missing.' }
. $idleServiceStateScript
$nativePortPlan = Get-StcvrcNativePortPlan -Path $env:STCVRC_NATIVE_PORT_PLAN
$expectedVersion = if ($Phase -in @('seed','recovery')) { '2.5.8' } else { '2.5.10' }
$script:nativePhase = $Phase
$script:nativeWaitTimedOut = $false
$script:nativeProcessTreeClosureUnconfirmed = $false
$script:nativeProcessTreeClosureFailure = $null
$script:guiNativeJob = $null
$script:serverNativeJob = $null
$script:nativePhaseWatch = [Diagnostics.Stopwatch]::StartNew()
Write-Host (New-CvrNativeDiagnosticLine -Phase $Phase -Event 'start' -Stage 'phase' -Outcome 'running')
$expectedGuiSha = if ($expectedVersion -eq '2.5.8') { [string]$env:CVR_258_GUI_SHA256 } else { [string]$env:CVR_2510_GUI_SHA256 }
$script:expectedServiceSha = if ($expectedVersion -eq '2.5.8') { [string]$env:CVR_258_SERVICE_SHA256 } else { [string]$env:CVR_2510_SERVICE_SHA256 }
if ($script:expectedServiceSha -notmatch '^[0-9a-f]{64}$') { throw "The pinned CVR $expectedVersion service SHA is missing or malformed." }
if (-not $env:STCVRC_BUILD_JSON -or -not (Test-Path -LiteralPath $env:STCVRC_BUILD_JSON -PathType Leaf)) { throw 'Fresh build identity report is missing.' }
$build = Get-Content -LiteralPath $env:STCVRC_BUILD_JSON -Raw | ConvertFrom-Json
$recipeSha = (& git -C $env:PR_SOURCE rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $build.schema_version -ne 1 -or $build.build_host -ne 'windows/amd64' -or $build.recipe_commit -ne $recipeSha) { throw 'Fresh build report does not belong to this Windows recipe.' }
$coreEntries = @($build.artifacts | Where-Object { $_.name -eq 'verge-mihomo.exe' -and $_.target -eq 'windows/amd64' })
if ($coreEntries.Count -ne 1 -or $coreEntries[0].sha256 -notmatch '^[0-9a-f]{64}$' -or [long]$coreEntries[0].size -lt 1) { throw 'Fresh Windows artifact identity is invalid.' }
$coreSha = [string]$coreEntries[0].sha256
if ((Get-Item -LiteralPath $env:CUSTOM_CORE).Length -ne [long]$coreEntries[0].size) { throw 'Fresh Windows artifact size changed after build.' }
if ((Get-FileHash -LiteralPath $env:CUSTOM_CORE -Algorithm SHA256).Hash.ToLowerInvariant() -ne $coreSha) { throw 'The candidate input is not the freshly built pinned core.' }
$script:expectedProgramFilesCoreSha = [string]$ExpectedProgramFilesCoreSha256
$script:expectedServiceCoreSha = [string]$ExpectedServiceCoreSha256
if ($Phase -eq 'recovery') {
    if ([string]::IsNullOrWhiteSpace($RecoveryServiceCorePreimagePath)) {
        throw "Recovery service-core preimage missing (stage=verify preimage; expected_sha=$($script:expectedServiceCoreSha))."
    }
    $recoverySource = [IO.Path]::GetFullPath($RecoveryServiceCorePreimagePath)
    $recoveryDirectory = [IO.Path]::GetDirectoryName($recoverySource)
    $recoveryRoot = [IO.Path]::GetFullPath($env:RUNNER_TEMP)
    if ([IO.Path]::GetFileName($recoverySource) -cne 'verge-mihomo.exe' -or
        -not [StringComparer]::OrdinalIgnoreCase.Equals([IO.Path]::GetDirectoryName($recoveryDirectory), $recoveryRoot) -or
        [IO.Path]::GetFileName($recoveryDirectory) -notmatch '^stcvrc-core-preimage-service-[0-9a-f]{32}$') {
        throw 'Recovery service-core preimage path is outside its unique pinned backup directory.'
    }
    if (-not (Test-Path -LiteralPath $recoverySource -PathType Leaf)) {
        throw "Recovery service-core preimage is missing (stage=verify preimage; expected_sha=$($script:expectedServiceCoreSha))."
    }
    $recoveryDirectoryItem = Get-Item -LiteralPath $recoveryDirectory -Force -ErrorAction Stop
    $recoveryFile = Get-Item -LiteralPath $recoverySource -Force -ErrorAction Stop
    if (-not $recoveryDirectoryItem.PSIsContainer -or
        (($recoveryDirectoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
        (($recoveryFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'Recovery service-core preimage directory or file is a reparse point.'
    }
    $recoverySourceSha = (Get-FileHash -LiteralPath $recoverySource -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($recoverySourceSha -cne $script:expectedServiceCoreSha) {
        throw "Recovery service-core preimage SHA256 mismatch: expected=$($script:expectedServiceCoreSha) actual=$recoverySourceSha."
    }
}
if ($Phase -ne 'recovery' -and (
    $script:expectedProgramFilesCoreSha -cne $coreSha -or
    $script:expectedServiceCoreSha -cne $coreSha
)) {
    throw 'Seed and exercise phases must use the fresh source-built core for both paths.'
}

$serviceName = 'clash_verge_service'
$serviceData = Join-Path $env:ProgramData 'clash-verge-service'
$serviceCore = Join-Path $serviceData 'cores\verge-mihomo.exe'
$expectedServiceExe = Join-Path $serviceData 'bin\clash-verge-service.exe'
$installedCore = Join-Path $env:ProgramFiles 'Clash Verge\verge-mihomo.exe'
$installRoot = Join-Path $env:ProgramFiles 'Clash Verge'
$guiPath = Join-Path $installRoot 'clash-verge.exe'
if (-not (Test-Path -LiteralPath $guiPath -PathType Leaf)) { throw "The verified CVR $expectedVersion GUI is absent from the installed payload." }
if ((Get-FileHash -LiteralPath $guiPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedGuiSha.ToLowerInvariant()) { throw "The installed CVR $expectedVersion GUI SHA256 does not match the pinned extracted payload." }
$installedCoreSha = (Get-FileHash -LiteralPath $installedCore -Algorithm SHA256).Hash.ToLowerInvariant()
if ($installedCoreSha -cne $script:expectedProgramFilesCoreSha) {
    throw "The installed CVR $expectedVersion Program Files core SHA256 mismatch: expected=$($script:expectedProgramFilesCoreSha) actual=$installedCoreSha"
}
if (-not (Test-Path -LiteralPath $serviceCore -PathType Leaf)) { throw "The installed CVR $expectedVersion service core path is missing." }
$serviceCoreSha = (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant()
if ($serviceCoreSha -cne $script:expectedServiceCoreSha) {
    throw "The installed CVR $expectedVersion service core SHA256 mismatch: expected=$($script:expectedServiceCoreSha) actual=$serviceCoreSha"
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'Clean-runner precondition failed: a CVR service already exists.' }
$failures = [Collections.Generic.List[string]]::new()
$script:usedPorts = [Collections.Generic.HashSet[int]]::new()
$script:fixtureSshKeyHash = $null
$script:fixtureSshKeyAlias = $null
function Add-Failure { param([string]$Message) $failures.Add($Message); Write-Host "ASSERTION FAILED: $Message" -ForegroundColor Red }

function Initialize-CvrNativeGuiWindowProbe {
    if ($script:nativeGuiWindowProbePowerShell) {
        [void](Update-CvrNativeGuiWindowProbeInitialization)
        if ($script:nativeGuiWindowProbeAvailable -or $script:nativeGuiWindowProbePowerShell) { return }
    }
    if ($script:nativeGuiWindowProbeType) {
        $script:nativeGuiWindowProbeAvailable = $true
        return
    }
    foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) {
        try {
            $script:nativeGuiWindowProbeType = $assembly.GetType('Stcvrc.CvrGuiWindowProbe', $false)
            if ($script:nativeGuiWindowProbeType) { break }
        } catch {}
    }
    if ($script:nativeGuiWindowProbeType) {
        $script:nativeGuiWindowProbeAvailable = $true
        return
    }

    $nativeSource = @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace Stcvrc
{
    public sealed class CvrNativeGuiWindowSnapshot
    {
        public bool ProcessIdentityVerified { get; set; }
        public bool LookupSucceeded { get; set; }
        public bool LookupError { get; set; }
        public bool WindowPresent { get; set; }
        public bool MainHandleMatches { get; set; }
    }

    public static class CvrGuiWindowProbe
    {
        private const uint GW_OWNER = 4;
        private delegate bool EnumWindowsProc(IntPtr window, IntPtr state);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr state);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr window);

        [DllImport("user32.dll")]
        private static extern IntPtr GetWindow(IntPtr window, uint command);

        private static bool IsSameLiveProcess(int processId, long expectedStartTimeUtcTicks)
        {
            try
            {
                using (Process process = Process.GetProcessById(processId))
                {
                    process.Refresh();
                    return !process.HasExited &&
                        process.StartTime.ToUniversalTime().Ticks == expectedStartTimeUtcTicks;
                }
            }
            catch
            {
                return false;
            }
        }

        public static Task<CvrNativeGuiWindowSnapshot> ObserveAsync(
            int processId, long expectedStartTimeUtcTicks, IntPtr mainWindowHandle, bool handlePresent)
        {
            return Task.Factory.StartNew(
                () => Observe(processId, expectedStartTimeUtcTicks, mainWindowHandle, handlePresent),
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
        }

        private static CvrNativeGuiWindowSnapshot Observe(
            int processId, long expectedStartTimeUtcTicks, IntPtr mainWindowHandle, bool handlePresent)
        {
            CvrNativeGuiWindowSnapshot result = new CvrNativeGuiWindowSnapshot();
            if (!IsSameLiveProcess(processId, expectedStartTimeUtcTicks))
            {
                return result;
            }

            bool windowPresent = false;
            bool mainHandleMatches = false;
            bool callbackFailed = false;
            bool lookupFailed = false;
            bool enumerationSucceeded = false;
            try
            {
                enumerationSucceeded = EnumWindows(delegate(IntPtr window, IntPtr state)
                {
                    try
                    {
                        if (!IsWindowVisible(window) || GetWindow(window, GW_OWNER) != IntPtr.Zero)
                        {
                            return true;
                        }

                        uint windowProcessId = 0;
                        if (GetWindowThreadProcessId(window, out windowProcessId) == 0)
                        {
                            lookupFailed = true;
                            return true;
                        }
                        if (windowProcessId == (uint)processId)
                        {
                            windowPresent = true;
                            if (handlePresent && window == mainWindowHandle)
                            {
                                mainHandleMatches = true;
                            }
                        }
                    }
                    catch
                    {
                        callbackFailed = true;
                    }
                    return true;
                }, IntPtr.Zero);
            }
            catch
            {
                callbackFailed = true;
            }

            bool processStillMatches = IsSameLiveProcess(processId, expectedStartTimeUtcTicks);
            result.ProcessIdentityVerified = processStillMatches;
            if (!processStillMatches || callbackFailed)
            {
                return result;
            }
            if (!enumerationSucceeded || lookupFailed)
            {
                result.LookupError = true;
                return result;
            }

            result.LookupSucceeded = true;
            result.WindowPresent = windowPresent;
            result.MainHandleMatches = mainHandleMatches;
            return result;
        }
    }
    }
'@
    $powerShell = $null
    try {
        $powerShell = [System.Management.Automation.PowerShell]::Create()
        $null = $powerShell.AddCommand('Add-Type').AddParameter('TypeDefinition', $nativeSource).AddParameter('ErrorAction', 'Stop')
        $script:nativeGuiWindowProbePowerShell = $powerShell
        $script:nativeGuiWindowProbeAsync = $powerShell.BeginInvoke()
    } catch {
        if ($powerShell) { try { $powerShell.Dispose() } catch {} }
        $script:nativeGuiWindowProbePowerShell = $null
        $script:nativeGuiWindowProbeAsync = $null
        $script:nativeGuiWindowProbeType = $null
        $script:nativeGuiWindowProbeAvailable = $false
    }
}

function Update-CvrNativeGuiWindowProbeInitialization {
    if ($script:nativeGuiWindowProbeAvailable) { return $true }
    $powerShell = $script:nativeGuiWindowProbePowerShell
    $async = $script:nativeGuiWindowProbeAsync
    if (-not $powerShell -or -not $async -or -not $async.IsCompleted) { return $false }

    $script:nativeGuiWindowProbeAvailable = $false
    try {
        $null = $powerShell.EndInvoke($async)
        if ($powerShell.HadErrors -or $powerShell.Streams.Error.Count -gt 0) { throw 'GUI window probe initialization failed.' }
        foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) {
            try {
                $script:nativeGuiWindowProbeType = $assembly.GetType('Stcvrc.CvrGuiWindowProbe', $false)
                if ($script:nativeGuiWindowProbeType) { break }
            } catch {}
        }
        $script:nativeGuiWindowProbeAvailable = $null -ne $script:nativeGuiWindowProbeType
    } catch {
        $script:nativeGuiWindowProbeType = $null
        $script:nativeGuiWindowProbeAvailable = $false
    } finally {
        try { $powerShell.Dispose() } catch {}
        $script:nativeGuiWindowProbePowerShell = $null
        $script:nativeGuiWindowProbeAsync = $null
    }
    return $script:nativeGuiWindowProbeAvailable
}

function Get-CvrNativeGuiWindowObservation {
    param(
        [Parameter(Mandatory)][object]$NativeObservation,
        [Parameter(Mandatory)][ValidateSet('true','false','unknown')][string]$HandlePresent
    )
    $unknownObservation = [PSCustomObject]@{
        ProcessIdentity = 'unknown'
        Lookup = 'unknown'
        TopLevelWindowPresent = 'unknown'
        HandleMatch = 'unknown'
    }
    try {
        if (-not [bool]$NativeObservation.ProcessIdentityVerified) { return $unknownObservation }
        if (-not [bool]$NativeObservation.LookupSucceeded) {
            if ([bool]$NativeObservation.LookupError) {
                return [PSCustomObject]@{
                    ProcessIdentity = 'same'
                    Lookup = 'error'
                    TopLevelWindowPresent = 'unknown'
                    HandleMatch = 'unknown'
                }
            }
            return $unknownObservation
        }

        $topLevelWindowPresent = if ([bool]$NativeObservation.WindowPresent) { 'true' } else { 'false' }
        $mainHandleMatch = 'unknown'
        if ($HandlePresent -ne 'unknown') {
            $mainHandleMatch = if ([bool]$NativeObservation.MainHandleMatches) { 'true' } else { 'false' }
        }
        return [PSCustomObject]@{
            ProcessIdentity = 'same'
            Lookup = 'ok'
            TopLevelWindowPresent = $topLevelWindowPresent
            HandleMatch = $mainHandleMatch
        }
    } catch {
        return $unknownObservation
    }
}

function Get-CvrNativeGuiWindowTimeoutDiagnostic {
    param(
        [Parameter(Mandatory)][ValidateSet('true','false','unknown')][string]$ProcessAlive,
        [Parameter(Mandatory)][ValidateSet('same','different','unknown')][string]$SessionMatch,
        [Parameter(Mandatory)][ValidateSet('true','false','unknown')][string]$HandlePresent,
        [Parameter(Mandatory)][ValidateSet('true','false','unknown')][string]$TitlePresent,
        [Parameter(Mandatory)][object]$WindowObservation,
        [Parameter(Mandatory)][long]$ElapsedMilliseconds
    )
    if ($ElapsedMilliseconds -lt 0) {
        throw 'GUI window readiness diagnostic elapsed time is invalid.'
    }
    foreach ($propertyName in @('ProcessIdentity','Lookup','TopLevelWindowPresent','HandleMatch')) {
        if (-not $WindowObservation.PSObject.Properties[$propertyName]) {
            throw 'GUI window readiness diagnostic observation is invalid.'
        }
    }

    $processIdentity = [string]$WindowObservation.ProcessIdentity
    $lookup = [string]$WindowObservation.Lookup
    $topLevelWindowPresent = [string]$WindowObservation.TopLevelWindowPresent
    $handleMatch = [string]$WindowObservation.HandleMatch
    if ($processIdentity -notin @('same','unknown') -or
        $lookup -notin @('ok','error','unknown') -or
        $topLevelWindowPresent -notin @('true','false','unknown') -or
        $handleMatch -notin @('true','false','unknown')) {
        throw 'GUI window readiness diagnostic observation is invalid.'
    }

    $reason = 'unknown'
    if ($ProcessAlive -eq 'false') {
        $reason = 'process-exited'
    } elseif ($ProcessAlive -eq 'true') {
        if ($SessionMatch -eq 'different') {
            $reason = 'session-mismatch'
        } elseif ($SessionMatch -eq 'same' -and $processIdentity -eq 'same') {
            if ($lookup -eq 'error') {
                $reason = 'window-lookup-error'
            } elseif ($lookup -eq 'ok' -and $topLevelWindowPresent -eq 'false') {
                $reason = 'window-unavailable'
            }
        }
    }

    return ("STCVRC_GUI_WINDOW_READY outcome=timeout processAlive={0} sessionMatch={1} handlePresent={2} titlePresent={3} topLevelWindowPresent={4} mainHandleMatch={5} windowLookup={6} processIdentity={7} reason={8} elapsedMs={9}" -f $ProcessAlive, $SessionMatch, $HandlePresent, $TitlePresent, $topLevelWindowPresent, $handleMatch, $lookup, $processIdentity, $reason, $ElapsedMilliseconds)
}

function Wait-CvrNativeGuiWindowReady {
    param(
        [Parameter(Mandatory)][object]$Process,
        [Parameter(Mandatory)][long]$ExpectedProcessStartTimeUtcTicks,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc
    )
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $diagnosticCaptureAt = $DeadlineUtc.AddSeconds(-2)
    $diagnosticProcessAlive = 'unknown'
    $diagnosticSessionMatch = 'unknown'
    $diagnosticHandlePresent = 'unknown'
    $diagnosticTitlePresent = 'unknown'
    $diagnosticMainWindowHandle = [IntPtr]::Zero
    $diagnosticWindowObservation = [PSCustomObject]@{
        ProcessIdentity = 'unknown'
        Lookup = 'unknown'
        TopLevelWindowPresent = 'unknown'
        HandleMatch = 'unknown'
    }
    $windowProbeTask = $null
    $diagnosticObservationCaptured = $false

    while ([DateTime]::UtcNow -lt $DeadlineUtc) {
        [void](Update-CvrNativeGuiWindowProbeInitialization)
        $Process.Refresh()
        if ($Process.HasExited) { throw 'Installed CVR GUI exited during startup.' }
        $mainWindowHandle = [IntPtr]$Process.MainWindowHandle
        $mainWindowTitle = [string]$Process.MainWindowTitle
        if ($mainWindowHandle -ne [IntPtr]::Zero -and -not [string]::IsNullOrWhiteSpace($mainWindowTitle)) {
            return $true
        }

        if (-not $diagnosticObservationCaptured -and
            [DateTime]::UtcNow -ge $diagnosticCaptureAt -and
            [DateTime]::UtcNow -lt $DeadlineUtc) {
            $diagnosticObservationCaptured = $true
            $diagnosticProcessAlive = 'true'
            $diagnosticMainWindowHandle = $mainWindowHandle
            $diagnosticHandlePresent = if ($mainWindowHandle -eq [IntPtr]::Zero) { 'false' } else { 'true' }
            $diagnosticTitlePresent = if ([string]::IsNullOrWhiteSpace($mainWindowTitle)) { 'false' } else { 'true' }
            $diagnosticSessionMatch = 'unknown'
            $currentProcess = $null
            try {
                $currentProcess = [Diagnostics.Process]::GetCurrentProcess()
                if ([int]$Process.SessionId -eq [int]$currentProcess.SessionId) {
                    $diagnosticSessionMatch = 'same'
                } else {
                    $diagnosticSessionMatch = 'different'
                }
            } catch {
                $diagnosticSessionMatch = 'unknown'
            } finally {
                if ($currentProcess) { $currentProcess.Dispose() }
            }
        }

        if ($null -eq $windowProbeTask -and
            $diagnosticObservationCaptured -and
            $script:nativeGuiWindowProbeAvailable -and
            $diagnosticSessionMatch -eq 'same' -and
            $ExpectedProcessStartTimeUtcTicks -gt 0) {
            try {
                $observeMethod = $script:nativeGuiWindowProbeType.GetMethod('ObserveAsync')
                $windowProbeTask = $observeMethod.Invoke($null, [object[]]@(
                    [int]$Process.Id,
                    $ExpectedProcessStartTimeUtcTicks,
                    $diagnosticMainWindowHandle,
                    ($diagnosticHandlePresent -eq 'true')
                ))
            } catch {
                $windowProbeTask = $null
            }
        }

        $remainingMilliseconds = ($DeadlineUtc - [DateTime]::UtcNow).TotalMilliseconds
        if ($remainingMilliseconds -gt 0) {
            Start-Sleep -Milliseconds ([int][Math]::Min(500, [Math]::Ceiling($remainingMilliseconds)))
        }
    }

    if ($windowProbeTask) {
        try {
            if ($windowProbeTask.IsCompleted -and -not $windowProbeTask.IsCanceled -and -not $windowProbeTask.IsFaulted) {
                $nativeObservation = $windowProbeTask.GetAwaiter().GetResult()
                $diagnosticWindowObservation = Get-CvrNativeGuiWindowObservation -NativeObservation $nativeObservation -HandlePresent $diagnosticHandlePresent
            }
        } catch {
            $diagnosticWindowObservation = [PSCustomObject]@{
                ProcessIdentity = 'unknown'
                Lookup = 'unknown'
                TopLevelWindowPresent = 'unknown'
                HandleMatch = 'unknown'
            }
        }
    }

    $elapsedMilliseconds = [long]$watch.ElapsedMilliseconds
    try {
        $diagnostic = Get-CvrNativeGuiWindowTimeoutDiagnostic -ProcessAlive $diagnosticProcessAlive -SessionMatch $diagnosticSessionMatch -HandlePresent $diagnosticHandlePresent -TitlePresent $diagnosticTitlePresent -WindowObservation $diagnosticWindowObservation -ElapsedMilliseconds $elapsedMilliseconds
    } catch {
        $diagnostic = "STCVRC_GUI_WINDOW_READY outcome=timeout processAlive=unknown sessionMatch=unknown handlePresent=unknown titlePresent=unknown topLevelWindowPresent=unknown mainHandleMatch=unknown windowLookup=unknown processIdentity=unknown reason=unknown elapsedMs=$elapsedMilliseconds"
    }
    try { Write-Host $diagnostic } catch {}
    throw 'Installed CVR GUI did not expose a native window on windows-2022.'
}

function Set-CvrNativeProcessTreeClosureFailure {
    param([object]$ErrorValue, [Parameter(Mandatory)][ValidateSet('fixture-server','gui-2.5.8','gui-2.5.10','sc-stop')][string]$Role)
    $exception = if ($ErrorValue -is [System.Management.Automation.ErrorRecord]) { $ErrorValue.Exception } else { $ErrorValue }
    if ($exception -isnot [Stcvrc.CvrNativeProcessException] -or [bool]$exception.TreeStopped) {
        $exception = New-CvrNativeProcessException -Role $Role -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false
    }
    $script:nativeProcessTreeClosureUnconfirmed = $true
    if (-not $script:nativeProcessTreeClosureFailure) { $script:nativeProcessTreeClosureFailure = $exception }
    return $script:nativeProcessTreeClosureFailure
}
function Get-FreeTcpPort {
    do {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start(); $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port; $listener.Stop()
    } while (-not $script:usedPorts.Add([int]$port))
    return $port
}
function Get-ServiceRuntimeDirectories {
    param([string]$ServiceUsersPath)
    if (-not (Test-Path -LiteralPath $ServiceUsersPath -PathType Container)) { return }
    foreach ($userDirectory in @(Get-ChildItem -LiteralPath $ServiceUsersPath -Directory -ErrorAction Stop)) {
        $runtimeDirectory = Join-Path $userDirectory.FullName 'runtime'
        if (Test-Path -LiteralPath $runtimeDirectory -PathType Container) { Get-Item -LiteralPath $runtimeDirectory }
    }
}
function Get-DefaultRouteSnapshot {
    @(Get-NetRoute -AddressFamily IPv4,IPv6 -ErrorAction Stop |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '::/0') } |
        ForEach-Object { "$($_.AddressFamily)|$($_.DestinationPrefix)|$($_.InterfaceIndex)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
}
function Get-PhysicalDnsSnapshot {
    $physical = @(Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object { [int]$_.ifIndex })
    @(Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 -ErrorAction Stop |
        Where-Object { $physical -contains [int]$_.InterfaceIndex } |
        ForEach-Object { "$($_.InterfaceIndex)|$($_.AddressFamily)|$(@($_.ServerAddresses) -join ',')" } | Sort-Object)
}
function Assert-SystemRoutesRemainScoped {
    param([string[]]$OriginalDefaults, [string[]]$OriginalDns, [string]$Phase)
    $difference = @(Compare-Object -ReferenceObject $OriginalDefaults -DifferenceObject @(Get-DefaultRouteSnapshot))
    if ($difference.Count) { throw "$Phase changed a system default route: $($difference | Out-String)" }
    $difference = @(Compare-Object -ReferenceObject $OriginalDns -DifferenceObject @(Get-PhysicalDnsSnapshot))
    if ($difference.Count) { throw "$Phase changed DNS servers on a physical adapter: $($difference | Out-String)" }
    $wide = @(Get-NetRoute -AddressFamily IPv4,IPv6 -ErrorAction Stop | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1') })
    if ($wide.Count) { throw "$Phase installed a broad /1 route that could capture general traffic." }
}
function Assert-FixtureRoute {
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction SilentlyContinue)
    if (-not $routes.Count) { throw 'The core did not install the explicit synthetic 198.18.0.0/16 route.' }
    $physical = @(Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object { [int]$_.ifIndex })
    if (-not @($routes | Where-Object { $physical -notcontains [int]$_.InterfaceIndex }).Count) { throw 'Synthetic route is not bound to a non-physical tunnel interface.' }
}
function Get-CdpEvaluationError {
    param($Result)
    if ($null -eq $Result) { return $null }
    $detailsProperty = $Result.PSObject.Properties['exceptionDetails']
    if (-not $detailsProperty -or $null -eq $detailsProperty.Value) { return $null }
    $details = $detailsProperty.Value
    $exception = $details.exception
    $exceptionMessage = $null
    if ($exception) {
        $descriptionProperty = $exception.PSObject.Properties['description']
        if ($descriptionProperty -and -not [string]::IsNullOrWhiteSpace([string]$descriptionProperty.Value)) {
            $exceptionMessage = [string]$descriptionProperty.Value
        } else {
            $valueProperty = $exception.PSObject.Properties['value']
            if ($valueProperty) {
                if ($null -eq $valueProperty.Value) {
                    $exceptionMessage = 'null'
                } elseif ($valueProperty.Value -is [string]) {
                    $exceptionMessage = [string]$valueProperty.Value
                } else {
                    $exceptionMessage = ConvertTo-Json -InputObject $valueProperty.Value -Compress -Depth 12
                }
            } else {
                $exceptionMessage = ConvertTo-Json -InputObject $exception -Compress -Depth 12
            }
        }
    } else {
        $exceptionMessage = 'no exception object'
    }
    return "$($details.text); exception=$exceptionMessage"
}
function Test-CdpEvaluationErrorFormatting {
    $primitive = [pscustomobject]@{
        exceptionDetails = [pscustomobject]@{
            text = 'Uncaught (in promise)'
            exception = [pscustomobject]@{ type = 'string'; value = 'primitive fixture rejection' }
        }
    }
    if ((Get-CdpEvaluationError -Result $primitive) -ne 'Uncaught (in promise); exception=primitive fixture rejection') {
        throw 'CDP exception formatting did not preserve a primitive exception.value.'
    }
    $described = [pscustomobject]@{
        exceptionDetails = [pscustomobject]@{
            text = 'Uncaught'
            exception = [pscustomobject]@{ type = 'object'; description = 'Error: fixture rejection' }
        }
    }
    if ((Get-CdpEvaluationError -Result $described) -ne 'Uncaught; exception=Error: fixture rejection') {
        throw 'CDP exception formatting did not preserve an exception.description.'
    }
    if ($null -ne (Get-CdpEvaluationError -Result ([pscustomobject]@{ result = [pscustomobject]@{ value = $true } }))) {
        throw 'CDP exception formatting treated a successful evaluation as an exception.'
    }
}
Test-CdpEvaluationErrorFormatting

function Get-CdpFailureSnapshot {
    param([string]$Command)
    $snapshot = [ordered]@{
        command = $Command
        websocketState = if ($script:cdp) { [string]$script:cdp.State } else { 'missing' }
        gui = $null
        devtools = $null
    }
    try {
        if ($script:guiProcess) {
            $script:guiProcess.Refresh()
            $gui = [ordered]@{
                pid = [int]$script:guiProcess.Id
                alive = (-not [bool]$script:guiProcess.HasExited)
                windowTitle = [string]$script:guiProcess.MainWindowTitle
                windowHandle = [string]$script:guiProcess.MainWindowHandle
            }
            if ($script:guiProcess.HasExited) { $gui.exitCode = [int]$script:guiProcess.ExitCode }
            $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($script:guiProcessId)" -ErrorAction Stop
            if ($process) {
                $gui.path = [string]$process.ExecutablePath
                $gui.parentPid = [int]$process.ParentProcessId
                if ($gui.path -and (Test-Path -LiteralPath $gui.path -PathType Leaf)) {
                    $gui.sha256 = (Get-FileHash -LiteralPath $gui.path -Algorithm SHA256).Hash.ToLowerInvariant()
                }
            }
            $snapshot.gui = $gui
        }
    } catch {
        $snapshot.guiReadError = $_.Exception.Message
    }
    try {
        if ($script:devtoolsPort -gt 0) {
            $pages = @(Invoke-RestMethod -Uri "http://127.0.0.1:$($script:devtoolsPort)/json/list" -TimeoutSec 2)
            $pageTargets = @($pages | Where-Object { $_.type -eq 'page' })
            $snapshot.devtools = [ordered]@{
                available = $true
                pageCount = $pageTargets.Count
                pages = @($pageTargets | ForEach-Object { [ordered]@{ title = [string]$_.title; type = [string]$_.type } })
            }
        }
    } catch {
        $snapshot.devtools = [ordered]@{ available = $false; error = $_.Exception.Message }
    }
    return (ConvertTo-Json -InputObject $snapshot -Compress -Depth 8)
}

function Request-CvrGuiExit {
    if (-not $script:cdp -or $script:cdp.State -ne [Net.WebSockets.WebSocketState]::Open) { throw 'The visible CVR WebView2 command channel is not connected for exit.' }
    if (-not $script:guiProcess -or $script:guiProcessId -le 0) { throw 'The exact CVR GUI process is unavailable for exit verification.' }
    $script:guiProcess.Refresh()
    if ($script:guiProcess.HasExited) {
        $snapshot = Get-CdpFailureSnapshot -Command 'exit_app'
        throw "Refusing exit_app because GUI PID $script:guiProcessId already exited; snapshot=$snapshot"
    }
    $script:cdpId++
    $expression = "(window.__TAURI_INTERNALS__.invoke('exit_app',{}),'exit-requested')"
    $packet = @{ id=$script:cdpId; method='Runtime.evaluate'; params=@{ expression=$expression; awaitPromise=$false; returnByValue=$true; userGesture=$true } } | ConvertTo-Json -Compress -Depth 8
    $bytes = [Text.Encoding]::UTF8.GetBytes($packet)
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        Send-CvrWebSocketMessage -Socket $script:cdp -Bytes $bytes -MessageType ([Net.WebSockets.WebSocketMessageType]::Text) -DeadlineUtc $deadline
    } catch {
        $snapshot = Get-CdpFailureSnapshot -Command 'exit_app'
        throw "Could not send CVR exit_app request: $($_.Exception.Message); snapshot=$snapshot"
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while ([DateTime]::UtcNow -lt $deadline) {
        $script:guiProcess.Refresh()
        if ($script:guiProcess.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    $script:guiProcess.Refresh()
    if (-not $script:guiProcess.HasExited) {
        $snapshot = Get-CdpFailureSnapshot -Command 'exit_app'
        throw "CVR exit_app did not terminate GUI PID $script:guiProcessId within 45 seconds; snapshot=$snapshot"
    }
    $exitCode = [int]$script:guiProcess.ExitCode
    if ($exitCode -ne 0) { throw "CVR exit_app terminated GUI PID $script:guiProcessId with exit code $exitCode." }
    Write-Host "CVR exit_app completed; GUI PID $script:guiProcessId exited with code 0."
    $script:cdp.Dispose()
    $script:cdp = $null
}

function Invoke-CvrCommand {
    param(
        [string]$Command,
        [hashtable]$Payload = @{},
        [DateTime]$DeadlineUtc = [DateTime]::MinValue
    )
    if (-not $script:cdp -or $script:cdp.State -ne [Net.WebSockets.WebSocketState]::Open) { throw 'The visible CVR WebView2 command channel is not connected.' }
    Write-Host "Tauri command dispatched: $Command."
    $script:cdpId++
    $jsonArgs = ConvertTo-Json -InputObject $Payload -Compress -Depth 20
    $expression = "(async()=>await window.__TAURI_INTERNALS__.invoke('$Command',$jsonArgs))()"
    $packet = @{ id=$script:cdpId; method='Runtime.evaluate'; params=@{ expression=$expression; awaitPromise=$true; returnByValue=$true; userGesture=$true } } | ConvertTo-Json -Compress -Depth 20
    $bytes = [Text.Encoding]::UTF8.GetBytes($packet)
    $boundedCallerDeadline = $DeadlineUtc -ne [DateTime]::MinValue
    $deadline = if ($boundedCallerDeadline) { $DeadlineUtc } else { [DateTime]::UtcNow.AddSeconds(120) }
    $commandWatch = [Diagnostics.Stopwatch]::StartNew()
    try {
        try {
            $reply = Invoke-CvrCdpRequest -Socket $script:cdp -PacketBytes $bytes -ExpectedId $script:cdpId -DeadlineUtc $deadline
        } catch {
            if ($boundedCallerDeadline) {
                if ($_.Exception -is [TimeoutException]) {
                    throw [TimeoutException]::new('CDP readiness request timed out (stage=webview-ipc reason=timeout).', $_.Exception)
                }
                throw [InvalidOperationException]::new('CDP readiness request failed (stage=webview-ipc reason=command-error).', $_.Exception)
            }
            $exceptionType = $_.Exception.GetType().FullName
            $snapshot = Get-CdpFailureSnapshot -Command $Command
            throw "CDP request failed while awaiting Tauri command '$Command' ($exceptionType): $($_.Exception.Message); snapshot=$snapshot"
        }
        $evaluationError = Get-CdpEvaluationError -Result $reply.result
        if ($null -ne $evaluationError) {
            $detailsJson = ConvertTo-Json -InputObject $reply.result.exceptionDetails -Compress -Depth 12
            throw "CVR Tauri command $Command failed: $evaluationError; details=$detailsJson"
        }
        if ($reply.result.result.PSObject.Properties.Name -contains 'value') { return $reply.result.result.value }
        return $null
    } finally {
        $commandWatch.Stop()
    }
}
function Assert-GlobalUiModesOff {
    param([string]$Phase)
    $settings = Invoke-CvrCommand -Command 'get_verge_config'
    foreach ($field in @('enable_tun_mode','enable_system_proxy','enable_auto_launch')) {
        $property = $settings.PSObject.Properties[$field]
        if ($property -and [bool]$property.Value) {
            throw "CVR global mode $field is unexpectedly enabled during $Phase."
        }
    }
    $internetSettingsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $internetSettings = Get-ItemProperty -LiteralPath $internetSettingsPath -ErrorAction SilentlyContinue
    $proxyEnableProperty = if ($internetSettings) { $internetSettings.PSObject.Properties['ProxyEnable'] } else { $null }
    if ($proxyEnableProperty) {
        if ([int]$proxyEnableProperty.Value -ne 0) { throw "Windows per-user ProxyEnable is enabled during $Phase." }
        Write-Host "Windows per-user ProxyEnable=0 during $Phase."
    } else {
        $probeUri = [Uri]'http://stcvrc-system-proxy-check.invalid/'
        $webProxy = [Net.WebRequest]::DefaultWebProxy
        if (-not $webProxy -or -not $webProxy.IsBypassed($probeUri)) {
            throw "Windows proxy state is unavailable or enabled during $Phase."
        }
        Write-Host "Windows system proxy resolver reports no proxy during $Phase; ProxyEnable was unavailable."
    }
}

function Invoke-DnsQuery {
    param([string]$Name, [string]$Address, [int]$Port, [ValidateSet('profile','app','subscription')][string]$ExpectedResolver)
    $labels = @()
    foreach ($label in $Name.Split('.')) { $encoded = [Text.Encoding]::ASCII.GetBytes($label); $labels += [byte]$encoded.Length; $labels += $encoded }
    $labels += [byte]0
    $query = [byte[]](@(0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00) + [byte[]]$labels + [byte[]]@(0x00,0x01,0x00,0x01))
    $targetAddress = [Net.IPAddress]::Parse($Address)
    $udp = [Net.Sockets.UdpClient]::new($targetAddress.AddressFamily)
    try {
        $udp.Client.ReceiveTimeout = 4000
        $endpoint = [Net.IPEndPoint]::new($targetAddress, $Port)
        [void]$udp.Send($query, $query.Length, $endpoint)
        try {
            $reply = $udp.Receive([ref]$endpoint)
        } catch {
            $exceptionType = $_.Exception.GetType().FullName
            $diagnostics = Get-DnsReceiveDiagnostics -FixtureName $Name -TargetAddress $Address -TargetPort $Port -ExpectedResolver $ExpectedResolver
            $target = '{0}:{1}' -f $Address, $Port
            throw "Synthetic DNS Receive failed for fixture $Name on live core endpoint $target; expected resolver=$ExpectedResolver ($exceptionType): $($_.Exception.Message); diagnostics=$diagnostics"
        }
    } finally { $udp.Dispose() }
    if ($reply.Length -lt 17 -or (($reply[3] -band 0x0f) -ne 0)) { throw "Invoke-DnsQuery received invalid DNS response for $Name." }
    $answers = ([int]$reply[6] -shl 8) -bor [int]$reply[7]
    $cursor = 12
    while ($cursor -lt $reply.Length -and $reply[$cursor] -ne 0) { $cursor += 1 + [int]$reply[$cursor] }
    $cursor += 5
    for ($i=0; $i -lt $answers -and $cursor+12 -le $reply.Length; $i++) {
        if (($reply[$cursor] -band 0xc0) -eq 0xc0) { $cursor += 2 }
        else { while ($reply[$cursor] -ne 0) { $cursor += 1 + [int]$reply[$cursor] }; $cursor++ }
        if ($cursor+10 -gt $reply.Length) { break }
        $type = ([int]$reply[$cursor] -shl 8) -bor [int]$reply[$cursor+1]
        $cursor += 8
        $length = ([int]$reply[$cursor] -shl 8) -bor [int]$reply[$cursor+1]
        $cursor += 2
        if ($cursor+$length -gt $reply.Length) { break }
        if ($type -eq 1 -and $length -eq 4) {
            $address = [Net.IPAddress]::new([byte[]]$reply[$cursor..($cursor+3)]).ToString()
            if ($address -notmatch '^198\.18\.') { throw "DNS returned non-synthetic answer $address for $Name." }
            return $address
        }
        $cursor += $length
    }
    throw "Core DNS returned no IPv4 answer for $Name."
}
function Invoke-TunHttp {
    param([string]$FakeAddress, [string]$FixtureName, [int]$Port)
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $task = $client.ConnectAsync([Net.IPAddress]::Parse($FakeAddress), $Port)
        if (-not $task.Wait(7000)) { throw "TUN connection timed out for $FixtureName." }
        $stream = $client.GetStream(); $stream.ReadTimeout = 7000; $stream.WriteTimeout = 7000
        $crlf = [string][char]13 + [char]10
        $request = 'GET / HTTP/1.1' + $crlf + "Host: $FixtureName" + $crlf + 'Connection: close' + $crlf + $crlf
        $bytes = [Text.Encoding]::ASCII.GetBytes($request); $stream.Write($bytes, 0, $bytes.Length)
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::ASCII, $false, 1024, $true)
        $response = $reader.ReadToEnd()
        if ($response -notmatch ('(?s)^HTTP/1\.[01] 200\b.*\r\n\r\nnative-fixture:' + [regex]::Escape($FixtureName))) {
            $status = ($response -split '\r?\n', 2)[0]
            $body = if ($response -match '(?s)\r?\n\r?\n(?<body>.*)$') { $Matches.body } else { '' }
            if ($body.Length -gt 256) { $body = $body.Substring(0, 256) }
            $body = $body.Replace(([string][char]13), '\r').Replace(([string][char]10), '\n')
            throw "Synthetic HTTP marker mismatch for $FixtureName; response status='$status'; body='$body'."
        }
        return $response
    } finally { $client.Dispose() }
}
function Wait-ServiceReady {
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    $lastState = $null
    $lastError = $null
    $deadlineExhausted = $false
    while ([DateTime]::UtcNow -lt $deadline) {
        try {
            $lastState = Invoke-CvrCommand -Command 'get_runtime_state' -DeadlineUtc $deadline
            $lastError = $null
            if (([string]$lastState.mode).ToLowerInvariant() -eq 'service' -and
                ([string]$lastState.service).ToLowerInvariant() -eq 'ready' -and
                [bool]$lastState.serviceUsable) { return $lastState }
        } catch { $lastError = $_.Exception.Message }
        $remainingMilliseconds = [int][Math]::Floor(($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if ($remainingMilliseconds -le 0) { $deadlineExhausted = $true; break }
        $sleepMilliseconds = [Math]::Min(700, $remainingMilliseconds)
        Start-Sleep -Milliseconds $sleepMilliseconds
    }
    $startupError = $null
    if (-not $deadlineExhausted -and [DateTime]::UtcNow -lt $deadline) {
        try { $startupError = Invoke-CvrCommand -Command 'get_core_startup_error' -DeadlineUtc $deadline } catch { $startupError = $_.Exception.Message }
    }
    $stateText = ConvertTo-Json -InputObject $lastState -Compress -Depth 10
    $startupText = ConvertTo-Json -InputObject $startupError -Compress -Depth 10
    $script:nativeWaitTimedOut = $true
    throw [TimeoutException]::new("get_runtime_state never reached service ready before deadline; lastState=$stateText; lastReadError=$lastError; coreStartupError=$startupText")
}
function Assert-LiveServiceIdentity {
    param([switch]$AllowStopped)
    $service = Get-Service -Name $serviceName -ErrorAction Stop
    $serviceRecord = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if (-not $serviceRecord) { throw 'CVR SCM service registration is missing.' }
    if ($AllowStopped) {
        if ($service.Status -ne 'Stopped' -or $serviceRecord.State -ne 'Stopped') { throw 'CVR SCM service was expected to be installed and stopped.' }
    } elseif ($service.Status -ne 'Running' -or $serviceRecord.State -ne 'Running') {
        throw 'CVR SCM service is not running.'
    }
    $imageMatch = [regex]::Match([string]$serviceRecord.PathName, '^"([^"]+)"|^(\S+)')
    if (-not $imageMatch.Success) { throw "Could not parse the registered service image path: $($serviceRecord.PathName)" }
    $imagePath = if ($imageMatch.Groups[1].Success) { $imageMatch.Groups[1].Value } else { $imageMatch.Groups[2].Value }
    $serviceExe = [IO.Path]::GetFullPath($imagePath)
    $expected = [IO.Path]::GetFullPath($expectedServiceExe)
    if (-not [StringComparer]::OrdinalIgnoreCase.Equals($serviceExe, $expected)) { throw "SCM service image differs from the expected CVR payload path: $serviceExe" }
    if (-not (Test-Path -LiteralPath $serviceExe -PathType Leaf)) { throw "SCM service image is missing: $serviceExe" }
    $serviceHash = (Get-FileHash -LiteralPath $serviceExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($serviceHash -ne $script:expectedServiceSha) { throw "SCM service image SHA256 differs from the pinned extracted CVR payload: $serviceHash" }
}
function Start-CvrService {
    if ($Phase -eq 'recovery') {
        $beforeStartSha = (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($beforeStartSha -cne $script:expectedServiceCoreSha) {
            throw "Recovery service-core SHA256 changed before GUI readiness: expected=$($script:expectedServiceCoreSha) actual=$beforeStartSha."
        }
        $existingService = Get-Service -Name $serviceName -ErrorAction Stop
        if ($existingService.Status -ne 'Running') {
            throw "Recovery helper-started service is not Running for fresh GUI startup: state=$($existingService.Status); service-core SHA256 expected=$($script:expectedServiceCoreSha) actual=$beforeStartSha."
        }
        Assert-LiveServiceIdentity
        $state = Wait-ServiceReady
        $serviceIdentity = Get-CvrNativeServiceProcessEvidence
        Assert-LiveCoreIdentity -ExpectedServiceProcessId $serviceIdentity.ProcessId -ExpectedServiceStartTimeUtcTicks $serviceIdentity.StartTimeUtcTicks
        Write-Host "Fresh CVR GUI startup selected the pinned $expectedVersion service core; mode=$($state.mode); service=$($state.service)."
        return
    }
    $outcome=Invoke-CvrCommand -Command 'install_service'
    if (([string]$outcome.status).ToLowerInvariant() -ne 'installed') { throw "Tauri install_service did not report installed: $($outcome | ConvertTo-Json -Compress -Depth 10)" }
    $deadline=[DateTime]::UtcNow.AddSeconds(30); $svc=$null
    while ([DateTime]::UtcNow -lt $deadline) {
        $svc=Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $svc -or $svc.Status -ne 'Running') { throw 'Tauri install_service did not start the SCM service.' }
    Assert-LiveServiceIdentity
    Write-Host "Tauri install_service created and started the verified CVR $expectedVersion service."
}
function Assert-LiveCoreIdentity {
    param(
        [Parameter(Mandatory)][int]$ExpectedServiceProcessId,
        [Parameter(Mandatory)][long]$ExpectedServiceStartTimeUtcTicks
    )
    $substep = 'expected-service'
    try {
        if ($ExpectedServiceProcessId -le 0 -or $ExpectedServiceStartTimeUtcTicks -le 0) { throw 'Expected SCM service identity is invalid.' }
        $substep = 'service-before'
        $serviceBefore = Get-CvrNativeServiceProcessEvidence
        $substep = 'service-before-binding'
        if ([int]$serviceBefore.ProcessId -ne $ExpectedServiceProcessId -or
            [long]$serviceBefore.StartTimeUtcTicks -ne $ExpectedServiceStartTimeUtcTicks) {
            throw 'The live synthetic service process does not match the expected SCM instance.'
        }
        $substep = 'core-enumeration'
        $allCores = @(Get-CimInstance Win32_Process -Filter "Name='verge-mihomo.exe'")
        if ($allCores.Count -ne 1) { throw "Expected exactly one live core process; found $($allCores.Count)." }
        $substep = 'core-path-binding'
        $processes = @($allCores | Where-Object { $_.ExecutablePath -and [IO.Path]::GetFullPath($_.ExecutablePath) -eq [IO.Path]::GetFullPath($serviceCore) })
        if ($processes.Count -ne 1) { throw "Expected one live core at the service staging path; found $($processes.Count)." }
        $substep = 'core-parent-binding'
        if ([uint32]$processes[0].ParentProcessId -ne [uint32]$ExpectedServiceProcessId) {
            $parentRole = 'unknown'
            try {
                $parentProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$([uint32]$processes[0].ParentProcessId)" -ErrorAction SilentlyContinue
                if ($null -eq $parentProcess) { $parentRole = 'missing' }
                elseif (-not [string]::IsNullOrWhiteSpace([string]$parentProcess.ExecutablePath)) {
                    $parentPath = [IO.Path]::GetFullPath([string]$parentProcess.ExecutablePath)
                    if ([StringComparer]::OrdinalIgnoreCase.Equals($parentPath,[IO.Path]::GetFullPath($expectedServiceExe))) { $parentRole = 'service-image' }
                    elseif ([StringComparer]::OrdinalIgnoreCase.Equals($parentPath,[IO.Path]::GetFullPath($guiPath))) { $parentRole = 'gui-image' }
                    else { $parentRole = 'other' }
                }
            } catch { $parentRole = 'unknown' }
            Write-Host "STCVRC_REPLAY_FIXTURE stage=live-core-identity substep=core-parent-binding outcome=failed parent_role=$parentRole"
            throw 'The live core is not a direct child of the expected SCM service process.'
        }
        $substep = 'core-hash-pin'
        if ((Get-FileHash -LiteralPath $processes[0].ExecutablePath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $script:expectedServiceCoreSha) { throw 'Live service core SHA256 mismatch.' }
        $substep = 'alpha-core-absence'
        if (@(Get-CimInstance Win32_Process -Filter "Name='verge-mihomo-alpha.exe'" -ErrorAction SilentlyContinue).Count) { throw 'Alpha core process started during acceptance.' }
        $substep = 'service-after'
        $serviceAfter = Get-CvrNativeServiceProcessEvidence
        $substep = 'service-after-binding'
        if ([int]$serviceAfter.ProcessId -ne $ExpectedServiceProcessId -or
            [long]$serviceAfter.StartTimeUtcTicks -ne $ExpectedServiceStartTimeUtcTicks) {
            throw 'The live synthetic service process does not match the expected SCM instance.'
        }
        $script:verifiedCorePid = [int]$processes[0].ProcessId
    } catch {
        Write-Host "STCVRC_REPLAY_FIXTURE stage=live-core-identity outcome=failed substep=$substep"
        throw
    }
}
function Get-CvrNativeSavedIntentObservation {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = [string]$identity.User.Value } finally { $identity.Dispose() }
    if ([string]::IsNullOrWhiteSpace($sid)) { throw 'The synthetic runner owner identity is unavailable.' }
    $ownerKey = Get-CvrIdleServiceOwnerKey -Sid $sid
    $active = Read-CvrIdleServiceJsonState -LiteralPath (Join-Path $serviceData 'active-owner.json') -StateKind 'ActiveOwner'
    if ($active.Status -cnotin @('Missing','Ready')) { throw 'Synthetic active-owner state is not readable and valid.' }
    $ownerPresent = $active.Status -ceq 'Ready'; $ownerMatches = $false
    if ($ownerPresent) {
        $key = Get-CvrIdleServiceExactProperty -Object $active.Value -Name 'owner_key'
        $identityProperty = Get-CvrIdleServiceExactProperty -Object $active.Value -Name 'identity'
        if ($null -eq $key -or $key.Value -isnot [string] -or $null -eq $identityProperty -or $identityProperty.Value -isnot [System.Management.Automation.PSCustomObject]) { throw 'Synthetic active-owner state is invalid.' }
        $windows = Get-CvrIdleServiceExactProperty -Object $identityProperty.Value -Name 'Windows'
        if ($null -eq $windows -or $windows.Value -isnot [System.Management.Automation.PSCustomObject]) { throw 'Synthetic active-owner state is invalid.' }
        $ownerSid = Get-CvrIdleServiceExactProperty -Object $windows.Value -Name 'sid'
        if ($null -eq $ownerSid -or $ownerSid.Value -isnot [string]) { throw 'Synthetic active-owner state is invalid.' }
        $ownerMatches = ([string]$key.Value -ceq $ownerKey -and [string]$ownerSid.Value -ceq $sid)
    }
    $desiredPath = Join-Path (Join-Path (Join-Path $serviceData 'users') $ownerKey) 'desired-state.json'
    $desired = Read-CvrIdleServiceJsonState -LiteralPath $desiredPath -StateKind 'DesiredState'
    if ($desired.Status -cnotin @('Missing','Ready')) { throw 'Synthetic saved intent is not readable and valid.' }
    $intentPresent = $desired.Status -ceq 'Ready'; $shouldRun = $false
    $generationText = $null; $lastClashConfigPresent = $false; $lastClashConfigSha256 = $null
    if ($intentPresent) {
        $intent = Get-CvrIdleServiceExactProperty -Object $desired.Value -Name 'core_should_be_running'
        $generation = Get-CvrIdleServiceExactProperty -Object $desired.Value -Name 'generation'
        $updatedAt = Get-CvrIdleServiceExactProperty -Object $desired.Value -Name 'updated_at'
        if ($null -eq $intent -or $intent.Value -isnot [bool] -or $null -eq $generation -or -not (Test-CvrIdleServiceU64 -Value $generation.Value) -or $null -eq $updatedAt -or -not (Test-CvrIdleServiceU64 -Value $updatedAt.Value)) { throw 'Synthetic saved intent is invalid.' }
        $shouldRun = [bool]$intent.Value
        $generationText = $generation.Value.ToString([Globalization.CultureInfo]::InvariantCulture)
        $lastClashConfig = Get-CvrIdleServiceExactProperty -Object $desired.Value -Name 'last_clash_config'
        if ($null -ne $lastClashConfig -and $null -ne $lastClashConfig.Value) {
            Assert-CvrIdleServiceClashConfig -Value $lastClashConfig.Value
            $configJson = ConvertTo-Json -InputObject $lastClashConfig.Value -Compress -Depth 32
            $configBytes = [Text.Encoding]::UTF8.GetBytes($configJson); $sha = [Security.Cryptography.SHA256]::Create()
            try { $lastClashConfigSha256 = [BitConverter]::ToString($sha.ComputeHash($configBytes)).Replace('-','').ToLowerInvariant() }
            finally { $sha.Dispose(); [Array]::Clear($configBytes,0,$configBytes.Length); $configJson = $null }
            $lastClashConfigPresent = $true
        }
    }
    return [PSCustomObject]@{
        ActiveOwnerPresent = [bool]$ownerPresent; ActiveOwnerMatches = [bool]$ownerMatches
        DesiredStatePresent = [bool]$intentPresent; CoreShouldBeRunning = [bool]$shouldRun
        Generation = $generationText; LastClashConfigPresent = [bool]$lastClashConfigPresent
        LastClashConfigSha256 = $lastClashConfigSha256
    }
}
function Assert-CvrNativePositiveIntent {
    param([string]$ExpectedGeneration,[string]$ExpectedConfigSha256)
    try {
        $observation = Get-CvrNativeSavedIntentObservation
    } catch {
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=positive-intent outcome=observation-unavailable'
        throw
    }
    $generationPresent = -not [string]::IsNullOrEmpty([string]$observation.Generation)
    $configHashPresent = -not [string]::IsNullOrEmpty([string]$observation.LastClashConfigSha256)
    if (-not $observation.ActiveOwnerPresent -or -not $observation.ActiveOwnerMatches -or -not $observation.DesiredStatePresent -or -not $observation.CoreShouldBeRunning -or -not $observation.LastClashConfigPresent -or -not $generationPresent -or -not $configHashPresent) {
        Write-Host "STCVRC_REPLAY_FIXTURE stage=positive-intent outcome=refused owner_present=$($observation.ActiveOwnerPresent) owner_matches=$($observation.ActiveOwnerMatches) desired_present=$($observation.DesiredStatePresent) running=$($observation.CoreShouldBeRunning) config_present=$($observation.LastClashConfigPresent) generation_present=$generationPresent config_hash_present=$configHashPresent"
        throw 'Synthetic saved-running intent is not owned by the current runner or lacks a valid saved config.'
    }
    if ($PSBoundParameters.ContainsKey('ExpectedGeneration') -and -not [StringComparer]::Ordinal.Equals([string]$observation.Generation,$ExpectedGeneration)) { throw 'Synthetic saved-running intent generation changed during the controlled replay.' }
    if ($PSBoundParameters.ContainsKey('ExpectedConfigSha256') -and -not [StringComparer]::Ordinal.Equals([string]$observation.LastClashConfigSha256,$ExpectedConfigSha256)) { throw 'Synthetic saved config changed during the controlled replay.' }
    return $observation
}
function Assert-CvrNativeExplicitIdleIntent {
    $observation = Get-CvrNativeSavedIntentObservation
    if ($observation.ActiveOwnerPresent -or $observation.CoreShouldBeRunning) { throw 'Synthetic explicit-stop state is not an ownerless idle baseline.' }
}
function Get-CvrNativeServiceProcessEvidence {
    Assert-LiveServiceIdentity
    $record = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if (-not $record -or $record.State -ne 'Running' -or [uint32]$record.ProcessId -le 0) {
        throw 'The verified synthetic CVR service process is not running.'
    }
    $processRecord = Get-CimInstance Win32_Process -Filter "ProcessId=$([uint32]$record.ProcessId)" -ErrorAction Stop
    if (-not $processRecord -or [string]::IsNullOrWhiteSpace([string]$processRecord.ExecutablePath)) {
        throw 'The verified synthetic CVR service process identity is unavailable.'
    }
    $actualPath = [IO.Path]::GetFullPath([string]$processRecord.ExecutablePath)
    $expectedPath = [IO.Path]::GetFullPath($expectedServiceExe)
    if (-not [StringComparer]::OrdinalIgnoreCase.Equals($actualPath,$expectedPath) -or
        (Get-FileHash -LiteralPath $actualPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $script:expectedServiceSha) {
        throw 'The live synthetic CVR service process does not match its pinned image.'
    }
    $process = [Diagnostics.Process]::GetProcessById([int]$record.ProcessId)
    try {
        $process.Refresh()
        if ($process.HasExited) { throw 'The verified synthetic CVR service process exited during identity capture.' }
        return [PSCustomObject]@{
            ProcessId = [int]$record.ProcessId
            StartTimeUtcTicks = [long]$process.StartTime.ToUniversalTime().Ticks
        }
    } finally { $process.Dispose() }
}
function Get-CvrNativeServiceCoreEvidence {
    param([Parameter(Mandatory)][object]$ExpectedService)
    $substep = 'service-recheck'
    try {
        $service = Get-CvrNativeServiceProcessEvidence
        $substep = 'expected-service-binding'
        if ([int]$service.ProcessId -ne [int]$ExpectedService.ProcessId -or
            [long]$service.StartTimeUtcTicks -ne [long]$ExpectedService.StartTimeUtcTicks) {
            throw 'The live synthetic service process does not match the expected SCM instance.'
        }
        $substep = 'live-core-identity'
        Assert-LiveCoreIdentity -ExpectedServiceProcessId ([int]$ExpectedService.ProcessId) -ExpectedServiceStartTimeUtcTicks ([long]$ExpectedService.StartTimeUtcTicks)
        $substep = 'core-process-open'
        $process = [Diagnostics.Process]::GetProcessById([int]$script:verifiedCorePid)
        try {
            $substep = 'core-process-state'
            $process.Refresh()
            if ($process.HasExited) { throw 'The verified synthetic CVR core exited during identity capture.' }
            $substep = 'core-start-time'
            return [PSCustomObject]@{
                ServiceProcessId = [int]$service.ProcessId
                ServiceStartTimeUtcTicks = [long]$service.StartTimeUtcTicks
                CoreProcessId = [int]$process.Id
                CoreStartTimeUtcTicks = [long]$process.StartTime.ToUniversalTime().Ticks
            }
        } finally { $process.Dispose() }
    } catch {
        Write-Host "STCVRC_REPLAY_FIXTURE stage=service-core-identity outcome=failed substep=$substep"
        throw
    }
}
function Get-CvrNativeServiceLogSnapshot {
    $path = Join-Path (Join-Path $serviceData 'logs') 'clash-verge-service_latest.log'
    $maximumBytes = 10 * 1024 * 1024
    $phase = 'metadata-before'
    $stream = $null
    try {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or [long]$item.Length -le 0 -or [long]$item.Length -gt $maximumBytes) { throw 'The pinned synthetic service log is absent, redirected, or outside its bounded size.' }
        $expectedLength = [long]$item.Length; $expectedWriteTicks = [long]$item.LastWriteTimeUtc.Ticks
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete; $bytes = $null
        $phase = 'bounded-read'
        try {
            $stream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,$share)
            if ([long]$stream.Length -ne $expectedLength) { throw 'The pinned synthetic service log changed during its bounded read.' }
            $bytes = New-Object byte[] ([int]$expectedLength); $offset = 0
            while ($offset -lt $bytes.Length) { $read = $stream.Read($bytes,$offset,$bytes.Length - $offset); if ($read -le 0) { throw 'The pinned synthetic service log changed during its bounded read.' }; $offset += $read }
            if ([long]$stream.Length -ne $expectedLength) { throw 'The pinned synthetic service log changed during its bounded read.' }
        } finally { if ($null -ne $stream) { $stream.Dispose() } }
        $phase = 'metadata-after'
        $after = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($after.PSIsContainer -or ($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or [long]$after.Length -ne $expectedLength -or [long]$after.LastWriteTimeUtc.Ticks -ne $expectedWriteTicks -or $bytes.Length -ne $expectedLength) { throw 'The pinned synthetic service log changed during its bounded read.' }
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=service-log-read outcome=pass branch=stable-snapshot'
        return [PSCustomObject]@{ Bytes=$bytes; Length=[long]$bytes.Length }
    } catch {
        Write-Host "STCVRC_CVR258_RESTORE_EVIDENCE phase=service-log-read outcome=refused branch=$phase"
        throw
    }
}
function New-CvrNativeServiceLogCheckpoint {
    $snapshot = Get-CvrNativeServiceLogSnapshot; $lastLineFeed = -1
    for ($i = $snapshot.Bytes.Length - 1; $i -ge 0; $i--) { if ($snapshot.Bytes[$i] -eq 10) { $lastLineFeed = $i; break } }
    if ($lastLineFeed -lt 0) { throw 'The pinned synthetic service log has no complete continuity boundary.' }
    $prefixLength = $lastLineFeed + 1; $sha = [Security.Cryptography.SHA256]::Create()
    try { $prefixHash = [BitConverter]::ToString($sha.ComputeHash($snapshot.Bytes,0,$prefixLength)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
    return [PSCustomObject]@{ PrefixLength=[long]$prefixLength; PrefixSha256=[string]$prefixHash; HadPartialLine=[bool]($prefixLength -lt $snapshot.Length) }
}
function Assert-CvrNativeServiceReplayLog {
    param([Parameter(Mandatory)][object]$Checkpoint,[Parameter(Mandatory)][string]$ExpectedGeneration)
    $phase = 'snapshot-read'
    try {
        $snapshot = Get-CvrNativeServiceLogSnapshot
        $phase = 'post-checkpoint-data'
        if ([long]$snapshot.Length -le [long]$Checkpoint.PrefixLength) { throw 'The pinned synthetic service log has no post-checkpoint replay evidence.' }
        $phase = 'prefix-hash'
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $prefixHash = [BitConverter]::ToString($sha.ComputeHash($snapshot.Bytes,0,[int]$Checkpoint.PrefixLength)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
        $phase = 'prefix-continuity'
        if (-not [StringComparer]::Ordinal.Equals($prefixHash,[string]$Checkpoint.PrefixSha256)) { throw 'The pinned synthetic service log continuity boundary changed.' }
        $phase = 'partial-line-boundary'
        $tailOffset = [int]$Checkpoint.PrefixLength
        if ([bool]$Checkpoint.HadPartialLine) {
            while ($tailOffset -lt $snapshot.Bytes.Length -and $snapshot.Bytes[$tailOffset] -ne 10) { $tailOffset++ }
            if ($tailOffset -ge $snapshot.Bytes.Length) { throw 'The pinned synthetic service log has no complete post-checkpoint line.' }
            $tailOffset++
        }
        $phase = 'tail-copy'
        $tailBytes = New-Object byte[] ($snapshot.Bytes.Length - $tailOffset)
        [Array]::Copy($snapshot.Bytes,$tailOffset,$tailBytes,0,$tailBytes.Length)
        $phase = 'tail-decode'
        try { $tailText = [Text.UTF8Encoding]::new($false,$true).GetString($tailBytes) }
        catch { throw 'The pinned synthetic service log tail is not valid UTF-8.' }
        finally { [Array]::Clear($tailBytes,0,$tailBytes.Length); [Array]::Clear($snapshot.Bytes,0,$snapshot.Bytes.Length) }
        $phase = 'restore-line-check'
        Assert-CvrNativeServiceReplayLogEvidence -TailText $tailText -ExpectedGeneration $ExpectedGeneration
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-log-check outcome=pass branch=single-generation-restore-line'
    } catch {
        Write-Host "STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-log-check outcome=refused branch=$phase"
        throw
    }
}

function Assert-CvrNativeServiceReplayLogEvidence {
    param([Parameter(Mandatory)][string]$TailText,[Parameter(Mandatory)][string]$ExpectedGeneration)
    $restoreLine = 'Restoring core from desired state generation ' + [regex]::Escape($ExpectedGeneration) + '\r?\n'
    $restoreMatches = [regex]::Matches($TailText,$restoreLine)
    $allRestoreMatches = [regex]::Matches($TailText,'Restoring core from desired state generation [0-9]+\r?\n')
    foreach ($marker in @(
        'Desired state restoration failed; keeping IPC available for GUI recovery:',
        'Received StartClash command',
        'Core started successfully'
    )) {
        if ($TailText.IndexOf($marker,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
            Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-line-check outcome=refused branch=conflicting-marker'
            throw 'The pinned synthetic service log contains conflicting restore or IPC-start evidence.'
        }
    }
    if ($allRestoreMatches.Count -gt 1) {
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-line-check outcome=refused branch=duplicate-restore-line'
        throw 'The pinned synthetic service log contains conflicting restore or IPC-start evidence.'
    }
    if ($restoreMatches.Count -ne 1) {
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-line-check outcome=refused branch=restore-line-missing-or-generation-mismatch'
        throw 'The pinned synthetic service log lacks one complete desired-state restore line for the saved generation.'
    }
    Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-line-check outcome=pass branch=single-generation-restore-line'
}

function Get-CvrNativeGuardFixtureOutcome {
    param([Parameter(Mandatory)][scriptblock]$Action,[Parameter(Mandatory)][AllowEmptyString()][string]$ExpectedMessage)
    try {
        & $Action
        return [PSCustomObject]@{ Outcome='accepted'; ExceptionClass='none' }
    } catch {
        if ([StringComparer]::Ordinal.Equals([string]$_.Exception.Message,$ExpectedMessage) -and $ExpectedMessage.Length -gt 0) {
            return [PSCustomObject]@{ Outcome='expected-refusal'; ExceptionClass='guard' }
        }
        $exceptionClass = if ($_.Exception.GetType().Name -ceq 'ParameterBindingException') { 'parameter-binding' } else { 'unexpected' }
        return [PSCustomObject]@{ Outcome='wrong-exception'; ExceptionClass=$exceptionClass }
    }
}

function Write-CvrNativeGuardFixtureResult {
    param([Parameter(Mandatory)][string]$CaseName,[Parameter(Mandatory)][object]$Observed,[Parameter(Mandatory)][ValidateSet('accepted','expected-refusal')][string]$ExpectedOutcome,[Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.List[string]]$Failures)
    $status = if ([string]$Observed.Outcome -ceq $ExpectedOutcome) { 'pass' } else { 'fail' }
    Write-Host "STCVRC_REPLAY_FIXTURE stage=service-intent-guard case=$CaseName outcome=$($Observed.Outcome) exception=$($Observed.ExceptionClass) result=$status"
    if ($status -ceq 'fail') { $Failures.Add($CaseName) }
}

function Test-CvrNativeServiceReplayEvidenceGuardFixtures {
    $failed = [Collections.Generic.List[string]]::new()
    $generation = '7'
    $restoreLine = "Restoring core from desired state generation $generation`n"
    $expectedConflict = 'The pinned synthetic service log contains conflicting restore or IPC-start evidence.'
    $markers = @(
        [PSCustomObject]@{ Name='restore-failure'; Text='Desired state restoration failed; keeping IPC available for GUI recovery:' },
        [PSCustomObject]@{ Name='ipc-start-request'; Text='Received StartClash command' },
        [PSCustomObject]@{ Name='ipc-start-success'; Text='Core started successfully' }
    )
    $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage '' -Action {
        Assert-CvrNativeServiceReplayLogEvidence -TailText $restoreLine -ExpectedGeneration $generation
    }
    Write-CvrNativeGuardFixtureResult -CaseName 'valid-restore-control' -Observed $observed -ExpectedOutcome accepted -Failures $failed
    foreach ($marker in $markers) {
        $tailText = $restoreLine + [string]$marker.Text + "`n"
        $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedConflict -Action {
            Assert-CvrNativeServiceReplayLogEvidence -TailText $tailText -ExpectedGeneration $generation
        }
        Write-CvrNativeGuardFixtureResult -CaseName ([string]$marker.Name) -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed
    }
    $expectedMissingRestore = 'The pinned synthetic service log lacks one complete desired-state restore line for the saved generation.'
    $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedMissingRestore -Action {
        Assert-CvrNativeServiceReplayLogEvidence -TailText "non-restore diagnostic`n" -ExpectedGeneration $generation
    }
    Write-CvrNativeGuardFixtureResult -CaseName 'restore-line-missing' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed
    $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedMissingRestore -Action {
        Assert-CvrNativeServiceReplayLogEvidence -TailText "Restoring core from desired state generation 8`n" -ExpectedGeneration $generation
    }
    Write-CvrNativeGuardFixtureResult -CaseName 'restore-generation-mismatch' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed
    $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedConflict -Action {
        Assert-CvrNativeServiceReplayLogEvidence -TailText ($restoreLine + $restoreLine) -ExpectedGeneration $generation
    }
    Write-CvrNativeGuardFixtureResult -CaseName 'duplicate-restore-line' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed

    $originalServiceData = $script:serviceData
    $readFixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('stcvrc-restore-evidence-' + [guid]::NewGuid().ToString('N'))
    try {
        if (Test-Path -LiteralPath $readFixtureRoot) { throw 'Synthetic restore-evidence fixture root already exists.' }
        $logs = Join-Path $readFixtureRoot 'logs'
        $null = New-Item -ItemType Directory -Path $logs -Force:$false -ErrorAction Stop
        $logPath = Join-Path $logs 'clash-verge-service_latest.log'
        $encoding = [Text.UTF8Encoding]::new($false)
        [IO.File]::WriteAllText($logPath,"seed baseline`n",$encoding)
        $script:serviceData = $readFixtureRoot
        $checkpoint = New-CvrNativeServiceLogCheckpoint
        [IO.File]::AppendAllText($logPath,$restoreLine,$encoding)
        $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage '' -Action {
            Assert-CvrNativeServiceReplayLog -Checkpoint $checkpoint -ExpectedGeneration $generation
        }
        Write-CvrNativeGuardFixtureResult -CaseName 'log-read-valid-control' -Observed $observed -ExpectedOutcome accepted -Failures $failed

        $readRefusalRoot = Join-Path $readFixtureRoot 'read-refusal-control'
        $readRefusalLogs = Join-Path $readRefusalRoot 'logs'
        $null = New-Item -ItemType Directory -Path $readRefusalLogs -Force:$false -ErrorAction Stop
        $null = New-Item -ItemType Directory -Path (Join-Path $readRefusalLogs 'clash-verge-service_latest.log') -Force:$false -ErrorAction Stop
        $script:serviceData = $readRefusalRoot
        $expectedReadRefusal = 'The pinned synthetic service log is absent, redirected, or outside its bounded size.'
        $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedReadRefusal -Action {
            $null = Get-CvrNativeServiceLogSnapshot
        }
        Write-CvrNativeGuardFixtureResult -CaseName 'log-read-metadata-refusal' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed

        $script:serviceData = $readFixtureRoot
        $lockedLog = [IO.File]::Open($logPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try {
            $expectedSharingRefusal = 'Synthetic service log read was refused by the sharing control.'
            $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedSharingRefusal -Action {
                try { $null = Get-CvrNativeServiceLogSnapshot }
                catch {
                    $baseException = $_.Exception.GetBaseException()
                    $exceptionCategory = if ($baseException -is [IO.IOException]) { 'io' } elseif ($baseException -is [System.UnauthorizedAccessException]) { 'access-denied' } else { 'other' }
                    if ($exceptionCategory -ceq 'io') {
                        Write-Host "STCVRC_CVR258_RESTORE_EVIDENCE_FIXTURE case=log-read-sharing-refusal outcome=expected-refusal category=$exceptionCategory"
                        throw $expectedSharingRefusal
                    }
                    Write-Host "STCVRC_CVR258_RESTORE_EVIDENCE_FIXTURE case=log-read-sharing-refusal outcome=unexpected-refusal category=$exceptionCategory"
                    throw 'Synthetic service log read control failed unexpectedly.'
                }
            }
        } finally { $lockedLog.Dispose() }
        Write-CvrNativeGuardFixtureResult -CaseName 'log-read-sharing-refusal' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed
    } catch {
        throw 'Synthetic restore-evidence read fixtures failed.'
    } finally {
        $script:serviceData = $originalServiceData
        if (Test-Path -LiteralPath $readFixtureRoot) {
            Remove-Item -LiteralPath $readFixtureRoot -Recurse -Force -ErrorAction Stop
        }
    }

    try {
        $service = Get-CvrNativeServiceProcessEvidence
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=service-intent-guard case=service-identity-setup outcome=pass exception=none result=pass'
    } catch {
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=service-intent-guard case=service-identity-setup outcome=setup-error exception=unexpected result=fail'
        throw 'Synthetic service-intent identity fixture setup failed.'
    }
    $expectedIdentityFailure = 'The live synthetic service process does not match the expected SCM instance.'
    $wrongProcessId = if ([int]$service.ProcessId -eq [int]::MaxValue) { [int]$service.ProcessId - 1 } else { [int]$service.ProcessId + 1 }
    $wrongStartTime = [long]$service.StartTimeUtcTicks + 1
    $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedIdentityFailure -Action {
        Assert-LiveCoreIdentity -ExpectedServiceProcessId $wrongProcessId -ExpectedServiceStartTimeUtcTicks ([long]$service.StartTimeUtcTicks)
    }
    Write-CvrNativeGuardFixtureResult -CaseName 'service-pid-binding' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed
    $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedIdentityFailure -Action {
        Assert-LiveCoreIdentity -ExpectedServiceProcessId ([int]$service.ProcessId) -ExpectedServiceStartTimeUtcTicks $wrongStartTime
    }
    Write-CvrNativeGuardFixtureResult -CaseName 'service-creation-time-binding' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed

    $serviceEvidenceCommand = Get-Command -Name Get-CvrNativeServiceProcessEvidence -CommandType Function -ErrorAction Stop
    $serviceEvidenceScriptBlock = $serviceEvidenceCommand.ScriptBlock
    $serviceEvidenceState = [PSCustomObject]@{
        Calls = 0
        First = $service
        Replacement = [PSCustomObject]@{ ProcessId = $wrongProcessId; StartTimeUtcTicks = $wrongStartTime }
    }
    $serviceEvidenceReplacement = {
        $serviceEvidenceState.Calls++
        if ($serviceEvidenceState.Calls -eq 1) { return $serviceEvidenceState.First }
        return $serviceEvidenceState.Replacement
    }.GetNewClosure()
    $observed = $null
    try {
        $null = Set-Item -Path 'Function:\Get-CvrNativeServiceProcessEvidence' -Value $serviceEvidenceReplacement
        $observed = Get-CvrNativeGuardFixtureOutcome -ExpectedMessage $expectedIdentityFailure -Action {
            Assert-LiveCoreIdentity -ExpectedServiceProcessId ([int]$service.ProcessId) -ExpectedServiceStartTimeUtcTicks ([long]$service.StartTimeUtcTicks)
        }
    } finally {
        $null = Set-Item -Path 'Function:\Get-CvrNativeServiceProcessEvidence' -Value $serviceEvidenceScriptBlock
    }
    $serviceEvidenceRestoredCommand = Get-Command -Name Get-CvrNativeServiceProcessEvidence -CommandType Function -ErrorAction Stop
    if (-not [object]::ReferenceEquals($serviceEvidenceScriptBlock, $serviceEvidenceRestoredCommand.ScriptBlock)) {
        throw 'Synthetic service process evidence function was not restored by reference.'
    }
    $restoredServiceEvidence = Get-CvrNativeServiceProcessEvidence
    if ([int]$restoredServiceEvidence.ProcessId -ne [int]$service.ProcessId -or
        [long]$restoredServiceEvidence.StartTimeUtcTicks -ne [long]$service.StartTimeUtcTicks -or
        $serviceEvidenceState.Calls -ne 2) {
        throw 'Synthetic service evidence mock escaped its bounded replacement fixture.'
    }
    Write-CvrNativeGuardFixtureResult -CaseName 'service-replacement-between-samples' -Observed $observed -ExpectedOutcome expected-refusal -Failures $failed
    Write-Host "STCVRC_REPLAY_FIXTURE stage=service-intent-guard case=service-replacement-between-samples samples=$($serviceEvidenceState.Calls) provider-restored=True"

    Write-Host "STCVRC_REPLAY_FIXTURE stage=service-intent-guard cases=13 failures=$($failed.Count) outcome=$(if ($failed.Count) { 'fail' } else { 'pass' })"
    if ($failed.Count) { throw ('Synthetic service-intent evidence fixtures failed: ' + ($failed -join ', ')) }
}
function Set-CvrNativeScmServiceState {
    param([Parameter(Mandatory)][ValidateSet('Running','Stopped')][string]$TargetState)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $service = Get-Service -Name $serviceName -ErrorAction Stop
    $record = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    $requiredInitialState = if ($TargetState -ceq 'Running') { 'Stopped' } else { 'Running' }
    if ([string]$service.Status -cne $requiredInitialState -or [string]$record.State -cne $requiredInitialState) { throw 'The synthetic CVR SCM transition did not begin from its required opposite state.' }
    if ($requiredInitialState -ceq 'Stopped') {
        if ([uint32]$record.ProcessId -ne 0) { throw 'The synthetic CVR service reports Stopped with a live process identity.' }
        Assert-LiveServiceIdentity -AllowStopped
    } else { Assert-LiveServiceIdentity }
    if ([DateTime]::UtcNow -ge $deadline) { throw 'The synthetic CVR SCM transition exceeded its bounded deadline before the request.' }
    if ($TargetState -ceq 'Running') { $service.Start() } else { $service.Stop() }
    while ([DateTime]::UtcNow -lt $deadline) {
        $service = Get-Service -Name $serviceName -ErrorAction Stop
        $record = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
        if ([string]$service.Status -ceq $TargetState -and [string]$record.State -ceq $TargetState) {
            if ($TargetState -ceq 'Running') {
                $processEvidence = Get-CvrNativeServiceProcessEvidence
            } else {
                if ([uint32]$record.ProcessId -ne 0) { throw 'The synthetic CVR service reports Stopped with a live process identity.' }
                Assert-LiveServiceIdentity -AllowStopped
            }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'The synthetic CVR SCM transition exceeded its bounded deadline during identity verification.' }
            if ($TargetState -ceq 'Running') { return $processEvidence }
            return
        }
        Start-Sleep -Milliseconds 200
    }
    throw 'The synthetic CVR SCM transition did not reach its bounded target state.'
}
function Wait-CvrNativeNoCore {
    param([Parameter(Mandatory)][ValidateRange(1,60)][int]$Seconds,[switch]$RequireServiceRunning,[switch]$RequireServiceStopped)
    if ($RequireServiceRunning -and $RequireServiceStopped) { throw 'The synthetic idle observer received incompatible service-state requirements.' }
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $cores = @(Get-CimInstance Win32_Process -Filter "Name='verge-mihomo.exe' OR Name='verge-mihomo-alpha.exe'" -ErrorAction Stop)
        if ($cores.Count) { throw 'A core process was present during the synthetic idle observation window.' }
        if ($RequireServiceRunning -or $RequireServiceStopped) {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            $record = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
            if ($RequireServiceRunning -and ([string]$service.Status -cne 'Running' -or [string]$record.State -cne 'Running' -or [uint32]$record.ProcessId -le 0)) { throw 'The pinned synthetic CVR service did not remain running during the idle observation window.' }
            if ($RequireServiceStopped -and ([string]$service.Status -cne 'Stopped' -or [string]$record.State -cne 'Stopped' -or [uint32]$record.ProcessId -ne 0)) { throw 'The pinned synthetic CVR service did not remain stopped during the idle observation window.' }
        }
        if ([DateTime]::UtcNow -ge $deadline) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
}
function Invoke-CvrNativeServiceIntentReplayAcceptance {
    $stage = 'service-mode preflight'
    $restoreEvidencePhase = 'not-entered'
    try {
        Assert-GlobalUiModesOff -Phase '2.5.8 service-intent replay preflight'
        Assert-SystemRoutesRemainScoped -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase '2.5.8 service-intent replay preflight'
        if (@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction SilentlyContinue).Count) { throw 'The synthetic TUN route is present before the service-intent test.' }
        $runtime = Invoke-CvrCommand -Command 'get_runtime_state'
        if (([string]$runtime.mode).ToLowerInvariant() -cne 'service' -or ([string]$runtime.service).ToLowerInvariant() -cne 'ready' -or -not [bool]$runtime.serviceUsable) { throw 'The preflight runtime is not verified service mode.' }
        Test-CvrNativeServiceReplayEvidenceGuardFixtures
        $stage = 'verify positive intent from the completed seed restart'
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=positive-intent substep=intent outcome=begin'
        $intentBeforeReplay = Assert-CvrNativePositiveIntent
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=positive-intent substep=intent outcome=pass'
        $stage = 'capture service identity before controlled replay'
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=positive-intent substep=service-identity outcome=begin'
        $beforeReplayService = Get-CvrNativeServiceProcessEvidence
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=positive-intent substep=service-identity outcome=pass'
        $stage = 'capture service-owned core identity before controlled replay'
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=positive-intent substep=core-identity outcome=begin'
        $beforeReplay = Get-CvrNativeServiceCoreEvidence -ExpectedService $beforeReplayService
        Write-Host 'STCVRC_REPLAY_FIXTURE stage=positive-intent substep=core-identity outcome=pass'

        $stage = 'SCM shutdown with intent preserved'
        $null = Set-CvrNativeScmServiceState -TargetState 'Stopped'
        Wait-CvrNativeNoCore -Seconds 5 -RequireServiceStopped
        $null = Assert-CvrNativePositiveIntent -ExpectedGeneration $intentBeforeReplay.Generation -ExpectedConfigSha256 $intentBeforeReplay.LastClashConfigSha256
        $logCheckpoint = New-CvrNativeServiceLogCheckpoint

        $stage = 'controlled SCM start and saved-intent replay'
        $firstRunningService = Set-CvrNativeScmServiceState -TargetState 'Running'
        if (-not $firstRunningService -or [int]$firstRunningService.ProcessId -le 0 -or [long]$firstRunningService.StartTimeUtcTicks -le 0) { throw 'The controlled SCM start has no verified service process identity.' }
        $null = Wait-ServiceReady
        $null = Assert-CvrNativePositiveIntent -ExpectedGeneration $intentBeforeReplay.Generation -ExpectedConfigSha256 $intentBeforeReplay.LastClashConfigSha256
        $afterReplay = Get-CvrNativeServiceCoreEvidence -ExpectedService $firstRunningService
        if ($afterReplay.ServiceProcessId -eq $beforeReplay.ServiceProcessId -or $afterReplay.CoreProcessId -eq $beforeReplay.CoreProcessId -or
            $afterReplay.ServiceStartTimeUtcTicks -le $beforeReplay.ServiceStartTimeUtcTicks -or $afterReplay.CoreStartTimeUtcTicks -le $beforeReplay.CoreStartTimeUtcTicks -or
            $afterReplay.ServiceProcessId -ne $firstRunningService.ProcessId -or $afterReplay.ServiceStartTimeUtcTicks -ne $firstRunningService.StartTimeUtcTicks) {
            throw 'SCM replay did not keep the first verified pinned service-owned process pair.'
        }
        Assert-GlobalUiModesOff -Phase '2.5.8 service-intent replay postcondition'
        Assert-SystemRoutesRemainScoped -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase '2.5.8 service-intent replay postcondition'

        $stage = 'read restore evidence on the same service-owned process pair'
        $restoreEvidencePhase = 'before-log-core-identity'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=before-log-core-identity outcome=begin'
        $beforeLog = Get-CvrNativeServiceCoreEvidence -ExpectedService $firstRunningService
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=before-log-core-identity outcome=pass'
        $restoreEvidencePhase = 'before-log-pair-check'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=before-log-pair-check outcome=begin'
        if ($beforeLog.ServiceProcessId -ne $firstRunningService.ProcessId -or
            $beforeLog.ServiceStartTimeUtcTicks -ne $firstRunningService.StartTimeUtcTicks -or
            $beforeLog.CoreProcessId -ne $afterReplay.CoreProcessId -or
            $beforeLog.CoreStartTimeUtcTicks -ne $afterReplay.CoreStartTimeUtcTicks) {
            throw 'The service-owned core pair changed before log verification.'
        }
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=before-log-pair-check outcome=pass'
        $restoreEvidencePhase = 'saved-intent-before-log'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=saved-intent-before-log outcome=begin'
        $null = Assert-CvrNativePositiveIntent -ExpectedGeneration $intentBeforeReplay.Generation -ExpectedConfigSha256 $intentBeforeReplay.LastClashConfigSha256
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=saved-intent-before-log outcome=pass'
        $restoreEvidencePhase = 'restore-log-read-check'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-log-read-check outcome=begin'
        Assert-CvrNativeServiceReplayLog -Checkpoint $logCheckpoint -ExpectedGeneration $intentBeforeReplay.Generation
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=restore-log-read-check outcome=pass'
        $restoreEvidencePhase = 'after-log-core-identity'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=after-log-core-identity outcome=begin'
        $afterLog = Get-CvrNativeServiceCoreEvidence -ExpectedService $firstRunningService
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=after-log-core-identity outcome=pass'
        $restoreEvidencePhase = 'after-log-pair-check'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=after-log-pair-check outcome=begin'
        if ($afterLog.ServiceProcessId -ne $firstRunningService.ProcessId -or
            $afterLog.ServiceStartTimeUtcTicks -ne $firstRunningService.StartTimeUtcTicks -or
            $afterLog.CoreProcessId -ne $beforeLog.CoreProcessId -or
            $afterLog.CoreStartTimeUtcTicks -ne $beforeLog.CoreStartTimeUtcTicks) {
            throw 'The service-owned core pair changed during log verification.'
        }
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=after-log-pair-check outcome=pass'
        $restoreEvidencePhase = 'saved-intent-after-log'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=saved-intent-after-log outcome=begin'
        $null = Assert-CvrNativePositiveIntent -ExpectedGeneration $intentBeforeReplay.Generation -ExpectedConfigSha256 $intentBeforeReplay.LastClashConfigSha256
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=saved-intent-after-log outcome=pass'
        Write-Host 'STCVRC_CVR258_RESTORE_EVIDENCE phase=complete outcome=pass'

        $stage = 'normal GUI exit and independent explicit-stop readback'
        $runtime = Wait-ServiceReady
        if (([string]$runtime.mode).ToLowerInvariant() -cne 'service' -or ([string]$runtime.service).ToLowerInvariant() -cne 'ready' -or -not [bool]$runtime.serviceUsable) { throw 'The controlled stop did not start from verified service mode.' }
        Request-CvrGuiExit 6>$null
        $script:guiProcess.Refresh()
        if (-not $script:guiProcess.HasExited -or [int]$script:guiProcess.ExitCode -ne 0) { throw 'The pinned GUI explicit-stop path did not exit successfully.' }
        Assert-CvrNativeExplicitIdleIntent
        Wait-CvrNativeNoCore -Seconds 2 -RequireServiceRunning
        $serviceBeforeIdleRestart = Get-CvrNativeServiceProcessEvidence

        $stage = 'SCM restart from explicit idle intent'
        $null = Set-CvrNativeScmServiceState -TargetState 'Stopped'
        Wait-CvrNativeNoCore -Seconds 2 -RequireServiceStopped
        Assert-CvrNativeExplicitIdleIntent
        $idleRunningService = Set-CvrNativeScmServiceState -TargetState 'Running'
        if (-not $idleRunningService -or $idleRunningService.ProcessId -eq $serviceBeforeIdleRestart.ProcessId -or
            $idleRunningService.StartTimeUtcTicks -le $serviceBeforeIdleRestart.StartTimeUtcTicks) {
            throw 'The idle-control SCM restart did not create a fresh pinned service process.'
        }
        Wait-CvrNativeNoCore -Seconds 15 -RequireServiceRunning
        Assert-CvrNativeExplicitIdleIntent
        $serviceAfterIdleObservation = Get-CvrNativeServiceProcessEvidence
        if ($serviceAfterIdleObservation.ProcessId -ne $idleRunningService.ProcessId -or
            $serviceAfterIdleObservation.StartTimeUtcTicks -ne $idleRunningService.StartTimeUtcTicks) {
            throw 'The pinned service process changed during the explicit-idle observation window.'
        }
        Assert-SystemRoutesRemainScoped -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase '2.5.8 explicit-stop idle control'
        if (@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction SilentlyContinue).Count) { throw 'The explicit-stop idle control left the synthetic TUN route installed.' }
        Write-Host 'STCVRC_CVR258_INTENT_REPLAY replay=observed owner=current intent=true config=stable generation=stable service_hash=pin_match core_hash=pin_match parent=service first_service_instance=verified same_pair_before_after_log=true restore_log_line=complete log_continuity=verified.'
        Write-Host 'STCVRC_CVR258_IDLE_CONTROL outcome=pass owner=absent intent=false explicit_stop=readback scm_restart=verified service_hash=pin_match core=absent observation_seconds=15 route_scope=preserved.'
    } catch {
        if ($stage -ceq 'read restore evidence on the same service-owned process pair') {
            Write-Host "STCVRC_CVR258_RESTORE_EVIDENCE phase=$restoreEvidencePhase outcome=refused"
        }
        throw "Controlled CVR service-intent acceptance failed at stage=$stage; raw state and exception details withheld."
    }
}
function Install-CvrRecoveryService {
    param([Parameter(Mandatory)][string]$CorePreimagePath)
    $stage = 'verify pinned helper'
    $helperSha = ''
    $expectedAclSha = ''
    $actualAclSha = ''
    $actualProgramFilesSha = ''
    $actualServiceCoreSha = ''
    try {
        $helperPath = [string]$env:CVR_258_SERVICE_INSTALL_HELPER_PATH
        $helperPin = [string]$env:CVR_258_SERVICE_INSTALL_HELPER_SHA256
        if ([IO.Path]::GetFileName($helperPath) -cne 'clash-verge-service-install.exe' -or
            -not (Test-Path -LiteralPath $helperPath -PathType Leaf) -or
            $helperPin -notmatch '^[0-9a-f]{64}$') {
            throw 'Pinned CVR 2.5.8 service-install helper path or digest is missing.'
        }
        $helperSha = (Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($helperSha -cne $helperPin) { throw "CVR 2.5.8 service-install helper SHA256 mismatch: expected=$helperPin actual=$helperSha." }

        $stage = 'capture restored destination ACL and verify split core preimages'
        $preimagePath = [IO.Path]::GetFullPath($CorePreimagePath)
        if ([IO.Path]::GetFileName($preimagePath) -cne 'verge-mihomo.exe' -or
            -not [StringComparer]::OrdinalIgnoreCase.Equals($preimagePath, [IO.Path]::GetFullPath($RecoveryServiceCorePreimagePath))) {
            throw 'The staged recovery service-core source is not the captured preimage with the helper-required basename.'
        }
        $sourceSha = (Get-FileHash -LiteralPath $preimagePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($sourceSha -cne $script:expectedServiceCoreSha) {
            throw "Recovery helper source SHA256 mismatch: expected=$($script:expectedServiceCoreSha) actual=$sourceSha."
        }
        $actualProgramFilesSha = (Get-FileHash -LiteralPath $installedCore -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualProgramFilesSha -cne $script:expectedProgramFilesCoreSha) {
            throw "Program Files preimage SHA256 mismatch before helper: expected=$($script:expectedProgramFilesCoreSha) actual=$actualProgramFilesSha."
        }
        $actualServiceCoreSha = (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualServiceCoreSha -cne $script:expectedServiceCoreSha) {
            throw "Restored service-core SHA256 mismatch before helper: expected=$($script:expectedServiceCoreSha) actual=$actualServiceCoreSha."
        }
        $preimageAcl = Get-Acl -LiteralPath $serviceCore -ErrorAction Stop
        $preimageAclSddl = [string]$preimageAcl.Sddl
        $expectedAclSha = Get-CvrStringSha256 -Value $preimageAclSddl

        $stage = 'invoke pinned helper with explicit service-core preimage'
        $null = Invoke-CvrPinnedNativeHelper -Version '2.5.8' -FilePath $helperPath -ExpectedSha256 $helperPin -ArgumentList @('--install-service','--install-core',$preimagePath,'--sha256',$script:expectedServiceCoreSha) -OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000

        $stage = 'verify helper-published Program Files and service-core hashes'
        $actualProgramFilesSha = (Get-FileHash -LiteralPath $installedCore -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualProgramFilesSha -cne $script:expectedProgramFilesCoreSha) {
            throw "Program Files preimage changed after helper: expected=$($script:expectedProgramFilesCoreSha) actual=$actualProgramFilesSha."
        }
        $actualServiceCoreSha = (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualServiceCoreSha -cne $script:expectedServiceCoreSha) {
            throw "Service-core preimage mismatch after helper: expected=$($script:expectedServiceCoreSha) actual=$actualServiceCoreSha."
        }

        $stage = 'restore and verify service-core ACL'
        $actualAclSddl = [string](Get-Acl -LiteralPath $serviceCore -ErrorAction Stop).Sddl
        if ($actualAclSddl -cne $preimageAclSddl) {
            Set-Acl -LiteralPath $serviceCore -AclObject $preimageAcl -ErrorAction Stop
        }
        $actualAclSddl = [string](Get-Acl -LiteralPath $serviceCore -ErrorAction Stop).Sddl
        $actualAclSha = Get-CvrStringSha256 -Value $actualAclSddl
        if ($actualAclSddl -cne $preimageAclSddl) {
            throw "Service-core ACL restore mismatch: expected_sddl_sha256=$expectedAclSha actual_sddl_sha256=$actualAclSha."
        }
        Write-Host "Recovery service-core ACL SDDL SHA256 expected=$expectedAclSha actual=$actualAclSha."

        $stage = 'verify restored split-core hashes and service-core ACL after helper'
        $actualProgramFilesSha = (Get-FileHash -LiteralPath $installedCore -Algorithm SHA256).Hash.ToLowerInvariant()
        $actualServiceCoreSha = (Get-FileHash -LiteralPath $serviceCore -Algorithm SHA256).Hash.ToLowerInvariant()
        $actualAclSddl = [string](Get-Acl -LiteralPath $serviceCore -ErrorAction Stop).Sddl
        $actualAclSha = Get-CvrStringSha256 -Value $actualAclSddl
        if ($actualProgramFilesSha -cne $script:expectedProgramFilesCoreSha -or
            $actualServiceCoreSha -cne $script:expectedServiceCoreSha -or
            $actualAclSddl -cne $preimageAclSddl) {
            throw "Split recovery preimage changed after helper: Program Files expected=$($script:expectedProgramFilesCoreSha) actual=$actualProgramFilesSha; service expected=$($script:expectedServiceCoreSha) actual=$actualServiceCoreSha; ACL SDDL SHA256 expected=$expectedAclSha actual=$actualAclSha."
        }

        $stage = 'verify helper-started service remains Running for fresh GUI startup'
        Assert-LiveServiceIdentity
        Write-Host "Recovery helper lifecycle verified: helper_sha256=$helperSha; Program Files core SHA256 expected=$($script:expectedProgramFilesCoreSha) actual=$actualProgramFilesSha; service core SHA256 expected=$($script:expectedServiceCoreSha) actual=$actualServiceCoreSha; service-core ACL SDDL SHA256 expected=$expectedAclSha actual=$actualAclSha."
    } catch {
        if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) { throw $_.Exception }
        throw "Recovery service install failed at stage [$stage]; helper_sha256=$helperSha; Program Files core SHA256 expected=$($script:expectedProgramFilesCoreSha) actual=$actualProgramFilesSha; service core SHA256 expected=$($script:expectedServiceCoreSha) actual=$actualServiceCoreSha; service-core ACL SDDL SHA256 expected=$expectedAclSha actual=$actualAclSha; $($_.Exception.Message)"
    }
}

function Invoke-CvrNativeTargetCleanup {
    $serverClosed = $true
    $guiClosed = $true
    if ($script:serverNativeJob) {
        $serverCleanup = Stop-CvrNativeProcessTree -NativeProcess $script:serverNativeJob -GraceWaitMilliseconds 500
        $serverClosed = [bool]$serverCleanup.confirmed
        if (-not $serverClosed) {
            $null = Set-CvrNativeProcessTreeClosureFailure -ErrorValue $serverCleanup.exception -Role 'fixture-server'
            Add-Failure 'Synthetic server process-tree closure is unconfirmed.'
        }
    }
    if ($script:guiNativeJob) {
        $guiCleanup = Stop-CvrNativeProcessTree -NativeProcess $script:guiNativeJob -GraceWaitMilliseconds 5000
        $guiClosed = [bool]$guiCleanup.confirmed
        if (-not $guiClosed) {
            $null = Set-CvrNativeProcessTreeClosureFailure -ErrorValue $guiCleanup.exception -Role $script:guiNativeJob.Role
            Add-Failure 'GUI process-tree closure is unconfirmed.'
        }
    }
    if (-not $serverClosed -or -not $guiClosed -or $script:nativeProcessTreeClosureUnconfirmed) {
        Add-Failure 'Target cleanup writes suppressed because native process-tree closure is unconfirmed.'
        Write-Host 'STCVRC_NATIVE_TARGET_CLEANUP outcome=suppressed reason=process-tree-unconfirmed'
        return
    }

    try {
        if (-not (Get-Command -Name Stop-CvrRunnerRuntime -CommandType Function -ErrorAction SilentlyContinue)) {
            throw 'Bounded CVR runtime stop is unavailable.'
        }
        Stop-CvrRunnerRuntime
    } catch {
        $null = Set-CvrNativeProcessTreeClosureFailure -ErrorValue $_.Exception -Role 'sc-stop'
        Add-Failure 'Bounded CVR runtime stop could not prove a safe stopped state.'
        Write-Host 'STCVRC_NATIVE_TARGET_CLEANUP outcome=suppressed reason=runtime-stop-unconfirmed'
        return
    }

    if (Test-Path -LiteralPath $script:subscriptionDnsStatePath) {
        Remove-Item -LiteralPath $script:subscriptionDnsStatePath -Force
    }
    Start-Sleep -Seconds 2
    if ($script:fixtureSshKeyHash -and $script:fixtureSshKeyAlias) {
        try {
            $serviceUsers = Join-Path $serviceData 'users'
            foreach ($runtimeDirectory in @(Get-ServiceRuntimeDirectories -ServiceUsersPath $serviceUsers | ForEach-Object { $_.FullName })) {
                $stagedKeyPath = Join-Path $runtimeDirectory $script:fixtureSshKeyAlias
                if (-not (Test-Path -LiteralPath $stagedKeyPath -PathType Leaf)) { continue }
                if ((Get-FileHash -LiteralPath $stagedKeyPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $script:fixtureSshKeyHash) {
                    Remove-Item -LiteralPath $stagedKeyPath -Force -ErrorAction Stop
                } else {
                    Add-Failure "SSH staged-key cleanup preserved unexpected content for alias $($script:fixtureSshKeyAlias)."
                }
            }
        } catch { Add-Failure "SSH staged-key cleanup: $($_.Exception.Message)" }
    }
    foreach ($route in @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction SilentlyContinue)) {
        try { $route | Remove-NetRoute -Confirm:$false -ErrorAction Stop }
        catch { Add-Failure "Could not remove exact synthetic route: $($_.Exception.Message)" }
    }
    Write-Host 'STCVRC_NATIVE_TARGET_CLEANUP outcome=complete'
}
function Assert-LiveSidecarCoreIdentity {
    $state = Invoke-CvrCommand -Command 'get_runtime_state'
    if (([string]$state.mode).ToLowerInvariant() -ne 'sidecar') { throw "Expected the explicitly isolated sidecar mode, got $($state.mode); snapshot=$(Get-NativeStateSnapshot -Phase 'core identity')." }
    $allCores = @(Get-CimInstance Win32_Process -Filter "Name='verge-mihomo.exe'")
    if ($allCores.Count -ne 1) { throw "Expected exactly one live sidecar core process; found $($allCores.Count)." }
    $path = [IO.Path]::GetFullPath([string]$allCores[0].ExecutablePath)
    if (-not [StringComparer]::OrdinalIgnoreCase.Equals($path,[IO.Path]::GetFullPath($installedCore))) { throw "Recovered/seeded core path differs from the installed custom core: $path" }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $script:expectedProgramFilesCoreSha) { throw 'Live sidecar core SHA256 mismatch.' }
    if (@(Get-CimInstance Win32_Process -Filter "Name='verge-mihomo-alpha.exe'" -ErrorAction SilentlyContinue).Count) { throw 'Alpha core process started during acceptance.' }
    $script:verifiedCorePid = [int]$allCores[0].ProcessId
}
function Get-RuntimeDnsListen {
    param([string]$Yaml)
    $insideDns = $false
    $dnsIndent = -1
    foreach ($line in ($Yaml -split "`r?`n")) {
        if (-not $insideDns) {
            if ($line -match '^(\s*)dns:\s*$') {
                $insideDns = $true
                $dnsIndent = $Matches[1].Length
            }
            continue
        }
        if ($line -match '^(\s*)\S' -and $Matches[1].Length -le $dnsIndent) { break }
        if ($line -match '^\s+listen\s*:\s*(.*?)\s*$') {
            return $Matches[1].Trim().Trim('"').Trim("'")
        }
    }
    return $null
}
function Get-RuntimeYaml {
    $yaml = [string](Invoke-CvrCommand -Command 'get_runtime_yaml')
    $script:lastRuntimeYaml = $yaml
    $script:lastRuntimeDnsListen = Get-RuntimeDnsListen -Yaml $yaml
    return $yaml
}
function Get-SafeDnsTargets {
    param([string]$Text)
    $targets = [Collections.Generic.List[string]]::new()
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '(?i)(?:udp://)?(?<address>127\.0\.0\.1|::1):(?<port>[0-9]{1,5})') {
            $target = '{0}={1}:{2}' -f 'loopback', $Matches['address'], $Matches['port']
            if (-not $targets.Contains($target)) { $targets.Add($target) }
            if ($targets.Count -ge 8) { break }
        }
    }
    return @($targets)
}
function Get-SafeDnsConfigurationSnapshot {
    $snapshot = [ordered]@{
        currentFixtureProfile = $null
        profileOverrideEnabled = $null
        runtimeListen = [string]$script:lastRuntimeDnsListen
        runtimeMode = $null
        runtimeLoopbackTargets = @()
        profileLoopbackTargets = @()
        appLoopbackTargets = @()
    }
    try {
        if (-not $script:lastRuntimeYaml) { $null = Get-RuntimeYaml }
        $runtime = [string]$script:lastRuntimeYaml
        $snapshot.runtimeListen = [string]$script:lastRuntimeDnsListen
        $snapshot.runtimeLoopbackTargets = @(Get-SafeDnsTargets -Text $runtime)
        if ($runtime -match '(?m)^\s+enhanced-mode:\s*(\S+)') { $snapshot.runtimeMode = [string]$Matches[1] }
        $profiles = Invoke-CvrCommand -Command 'get_profiles'
        $uid = [string]$profiles.current
        $profile = @($profiles.items | Where-Object { [string]$_.uid -eq $uid } | Select-Object -First 1)
        if ($profile.Count -and ([string]$profile[0].name) -in @('native-fixture-a','native-fixture-b')) {
            $snapshot.currentFixtureProfile = [string]$profile[0].name
            $profileText = [string](Invoke-CvrCommand -Command 'read_profile_file' -Payload @{ index=$uid })
            $snapshot.profileLoopbackTargets = @(Get-SafeDnsTargets -Text $profileText)
        }
        $verge = Invoke-CvrCommand -Command 'get_verge_config'
        $settings = $verge.profile_dns_settings
        if ($null -eq $settings) { $settings = $verge.profileDnsSettings }
        $entry = if ($settings) { $settings.PSObject.Properties[$uid] } else { $null }
        if ($entry -and $entry.Value -and $entry.Value.PSObject.Properties['enabled']) {
            $snapshot.profileOverrideEnabled = [bool]$entry.Value.enabled
        }
        $appText = [string](Invoke-CvrCommand -Command 'get_dns_config_content')
        $snapshot.appLoopbackTargets = @(Get-SafeDnsTargets -Text $appText)
    } catch {
        $snapshot.readError = $_.Exception.Message
        if ($snapshot.readError.Length -gt 300) { $snapshot.readError = $snapshot.readError.Substring(0,300) }
    }
    return $snapshot
}
function Get-ProcessEvidence {
    param([int]$ProcessId)
    $evidence = [ordered]@{ pid = $ProcessId; found = $false }
    if ($ProcessId -le 0) { return $evidence }
    try {
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction Stop
        if ($process) {
            $evidence.found = $true
            $evidence.name = [string]$process.Name
            $evidence.path = [string]$process.ExecutablePath
            $evidence.parentPid = [int]$process.ParentProcessId
            if ($evidence.path -and (Test-Path -LiteralPath $evidence.path -PathType Leaf)) {
                $evidence.sha256 = (Get-FileHash -LiteralPath $evidence.path -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
    } catch { $evidence.readError = $_.Exception.Message }
    return $evidence
}
function Get-BoundedLogTail {
    param([string]$Path, [int]$Count = 20)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    try {
        return @(Get-Content -LiteralPath $Path -Tail $Count | ForEach-Object {
            $line = [string]$_
            if ($line.Length -gt 300) { $line.Substring(0,300) } else { $line }
        })
    } catch { return @("log-read-error: $($_.Exception.Message)") }
}
function Get-DnsReceiveDiagnostics {
    param([string]$FixtureName, [string]$TargetAddress, [int]$TargetPort, [string]$ExpectedResolver)
    $ports = @($TargetPort, $script:profileDnsPort, $script:appDnsPort) | Select-Object -Unique
    $listeners = @()
    foreach ($port in $ports) {
        $owners = @()
        $readError = $null
        try {
            foreach ($endpoint in @(Get-NetUDPEndpoint -LocalPort $port -ErrorAction Stop)) {
                $ownerPid = [int]$endpoint.OwningProcess
                $owners += [ordered]@{
                    localAddress = [string]$endpoint.LocalAddress
                    localPort = [int]$endpoint.LocalPort
                    process = Get-ProcessEvidence -ProcessId $ownerPid
                }
            }
        } catch { $readError = $_.Exception.Message }
        $listeners += [ordered]@{ port = [int]$port; owners = $owners; readError = $readError }
    }
    $cores = @()
    try {
        foreach ($core in @(Get-CimInstance Win32_Process -Filter "Name='verge-mihomo.exe'" -ErrorAction Stop)) {
            $cores += Get-ProcessEvidence -ProcessId ([int]$core.ProcessId)
        }
    } catch { $cores = @([ordered]@{ readError = $_.Exception.Message }) }
    $serviceInfo = $null
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='clash_verge_service'" -ErrorAction Stop
        if ($service) {
            $serviceInfo = [ordered]@{
                state = [string]$service.State
                process = Get-ProcessEvidence -ProcessId ([int]$service.ProcessId)
            }
        }
    } catch { $serviceInfo = [ordered]@{ readError = $_.Exception.Message } }
    $serverInfo = [ordered]@{ alive = $null; process = $null }
    try {
        if ($script:serverProcess) {
            $script:serverProcess.Refresh()
            $serverInfo.alive = (-not [bool]$script:serverProcess.HasExited)
            $serverInfo.process = Get-ProcessEvidence -ProcessId ([int]$script:serverProcess.Id)
            if ($script:serverProcess.HasExited) { $serverInfo.exitCode = [int]$script:serverProcess.ExitCode }
        }
    } catch { $serverInfo.readError = $_.Exception.Message }
    $diagnostics = [ordered]@{
        fixture = $FixtureName
        expectedResolver = $ExpectedResolver
        target = ('{0}:{1}' -f $TargetAddress, $TargetPort)
        dnsConfiguration = Get-SafeDnsConfigurationSnapshot
        runtimeDnsListen = [string]$script:lastRuntimeDnsListen
        fixtureExpectedPort = [int]$script:dnsPort
        udpListeners = $listeners
        coreProcesses = $cores
        service = $serviceInfo
        fixtureServer = $serverInfo
        dnsLogTail = Get-BoundedLogTail -Path $script:dnsLogPath -Count 20
        serverStdoutTail = Get-BoundedLogTail -Path $script:serverStdoutPath -Count 20
        serverStderrTail = Get-BoundedLogTail -Path $script:serverStderrPath -Count 20
    }
    return (ConvertTo-Json -InputObject $diagnostics -Compress -Depth 10)
}
function Assert-VerifiedRuntimeDnsListener {
    param([string]$Address, [int]$Port, [string]$FixtureName, [ValidateSet('profile','app','subscription')][string]$ExpectedResolver)
    $serviceIdentity = Get-CvrNativeServiceProcessEvidence
    Assert-LiveCoreIdentity -ExpectedServiceProcessId $serviceIdentity.ProcessId -ExpectedServiceStartTimeUtcTicks $serviceIdentity.StartTimeUtcTicks
    $expectedPid = [int]$script:verifiedCorePid
    if ($expectedPid -le 0) { throw 'The verified service core has no process ID for DNS listener ownership.' }
    $allowedAddresses = @($Address)
    $endpointText = '{0}:{1}' -f $Address, $Port
    try {
        $listeners = @(Get-NetUDPEndpoint -LocalPort $Port -ErrorAction Stop | Where-Object { $allowedAddresses -contains [string]$_.LocalAddress })
    } catch {
        $diagnostics = Get-DnsReceiveDiagnostics -FixtureName $FixtureName -TargetAddress $Address -TargetPort $Port -ExpectedResolver $ExpectedResolver
        throw "Could not inspect the live runtime DNS UDP listener at endpoint $endpointText; error=$($_.Exception.Message); diagnostics=$diagnostics"
    }
    $ownerPids = @($listeners | ForEach-Object { [int]$_.OwningProcess } | Sort-Object -Unique)
    if (-not $listeners.Count -or $ownerPids.Count -ne 1 -or $ownerPids[0] -ne $expectedPid) {
        $diagnostics = Get-DnsReceiveDiagnostics -FixtureName $FixtureName -TargetAddress $Address -TargetPort $Port -ExpectedResolver $ExpectedResolver
        throw "Runtime DNS endpoint $endpointText has no exact-address UDP listener owned by the verified service core PID $expectedPid; diagnostics=$diagnostics"
    }
    Write-Host "Verified runtime DNS UDP endpoint $endpointText is owned by source-matched service core PID $expectedPid."
}
function Get-VerifiedRuntimeDnsEndpoint {
    param([int]$FixtureExpectedPort, [string]$FixtureName, [ValidateSet('profile','app','subscription')][string]$ExpectedResolver)
    $null = Get-RuntimeYaml
    $listen = [string]$script:lastRuntimeDnsListen
    $match = [regex]::Match($listen, '^(?<address>127\.0\.0\.1|\[::1\]):(?<port>[1-9][0-9]{0,4})$')
    if (-not $match.Success) { throw "Live core DNS listen is missing or not loopback-scoped: [$listen]." }
    $port = [int]$match.Groups['port'].Value
    if ($port -gt 65535) { throw "Live core DNS listen has an invalid port: [$listen]." }
    $address = $match.Groups['address'].Value.Trim('[',']')
    $script:lastRuntimeDnsAddress = $address
    $script:lastRuntimeDnsPort = $port
    Assert-VerifiedRuntimeDnsListener -Address $address -Port $port -FixtureName $FixtureName -ExpectedResolver $ExpectedResolver
    Write-Host "Live core DNS listener $listen; fixture profile expected port $FixtureExpectedPort."
    return [PSCustomObject]@{ address = $address; port = $port; listen = $listen }
}

function Get-NativeStateSnapshot {
    param([string]$Phase)
    $snapshot = [ordered]@{
        phase = $Phase
        currentProfileUid = $null
        fixtureProfiles = @()
        runtimeMode = $null
        runtimeRuleLines = @()
        service = $null
        coreProcesses = @()
    }
    try {
        $profiles = Invoke-CvrCommand -Command 'get_profiles'
        $snapshot.currentProfileUid = [string]$profiles.current
        foreach ($name in @('native-fixture-a','native-fixture-b')) {
            foreach ($item in @($profiles.items | Where-Object { $_.name -eq $name })) {
                $snapshot.fixtureProfiles += [ordered]@{
                    name = [string]$item.name
                    uid = [string]$item.uid
                    selected = @($item.selected | ForEach-Object {
                        [ordered]@{ group = [string]$_.name; now = [string]$_.now }
                    })
                }
            }
        }
    } catch { $snapshot.profilesError = $_.Exception.Message }
    try {
        $state = Invoke-CvrCommand -Command 'get_runtime_state'
        $snapshot.runtimeMode = [string]$state.mode
        if ($state.PSObject.Properties.Name -contains 'status') { $snapshot.runtimeStatus = [string]$state.status }
    } catch { $snapshot.runtimeStateError = $_.Exception.Message }
    try {
        $yaml = Get-RuntimeYaml
        $snapshot.runtimeRuleLines = @($yaml -split '\r?\n' | Where-Object { $_ -match '(^\s*rules:|native-fixture-[ab]\.invalid|native-fixture-[ab])' } | Select-Object -First 20)
    } catch { $snapshot.runtimeYamlError = $_.Exception.Message }
    try {
        $snapshot.dnsConfiguration = Get-SafeDnsConfigurationSnapshot
    } catch { $snapshot.dnsConfigurationError = $_.Exception.Message }
    $snapshot.fixtureHttpServerStdoutTail = @(Get-BoundedLogTail -Path $script:serverStdoutPath -Count 12)
    $snapshot.fixtureHttpServerStderrTail = @(Get-BoundedLogTail -Path $script:serverStderrPath -Count 12)
    try {
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        $serviceRecord = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($svc -or $serviceRecord) {
            $serviceNameValue = if ($serviceRecord) { [string]$serviceRecord.Name } else { [string]$svc.Name }
            $serviceStatus = if ($svc) { [string]$svc.Status } else { $null }
            $serviceState = if ($serviceRecord) { [string]$serviceRecord.State } else { $null }
            $servicePid = if ($serviceRecord) { [int]$serviceRecord.ProcessId } else { 0 }
            $snapshot.service = [ordered]@{
                name = $serviceNameValue
                status = $serviceStatus
                state = $serviceState
                processId = $servicePid
            }
        }
    } catch { $snapshot.serviceError = $_.Exception.Message }
    try {
        foreach ($process in @(Get-CimInstance Win32_Process -Filter "Name='verge-mihomo.exe' OR Name='verge-mihomo-alpha.exe'" -ErrorAction Stop)) {
            $hash = $null
            if ($process.ExecutablePath -and (Test-Path -LiteralPath $process.ExecutablePath -PathType Leaf)) {
                $hash = (Get-FileHash -LiteralPath $process.ExecutablePath -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            $snapshot.coreProcesses += [ordered]@{
                name = [string]$process.Name
                pid = [int]$process.ProcessId
                path = [string]$process.ExecutablePath
                sha256 = $hash
            }
        }
    } catch { $snapshot.coreProcessError = $_.Exception.Message }
    return (ConvertTo-Json -InputObject $snapshot -Compress -Depth 8)
}
function Wait-RuntimeRule {
    param([string]$Rule)
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while ([DateTime]::UtcNow -lt $deadline) { $yaml=Get-RuntimeYaml; if ($yaml.Contains($Rule)) { return $yaml }; Start-Sleep -Milliseconds 500 }
    throw "Loaded runtime did not contain $Rule."
}
function Invoke-CvrRestartCore {
    param([string]$Phase)
    try {
        [void](Invoke-CvrCommand -Command 'restart_core')
    } catch {
        $failure = $_.Exception.Message
        $startupError = $null
        try { $startupError = Invoke-CvrCommand -Command 'get_core_startup_error' }
        catch { $startupError = $_.Exception.Message }
        $startupText = ConvertTo-Json -InputObject $startupError -Compress -Depth 8
        $snapshot = Get-NativeStateSnapshot -Phase "$Phase restart failure"
        throw "$Phase restart_core failed: $failure; coreStartupError=$startupText; snapshot=$snapshot"
    }
}

function Add-FixtureProfile {
    param([string]$Name, [string]$AllowName, [string]$RejectName, [int]$DnsPort, [int]$ProfileDnsPort, [int]$ControllerPort, [int]$ProxyPortA, [int]$ProxyPortB)
    $yaml = @"
mode: rule
log-level: info
allow-lan: false
bind-address: 127.0.0.1
external-controller: 127.0.0.1:$ControllerPort
ipv6: false
dns:
  enable: true
  listen: 127.0.0.1:$DnsPort
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 127.0.0.1
  nameserver:
    - udp://127.0.0.1:$ProfileDnsPort
  proxy-server-nameserver:
    - udp://127.0.0.1:$ProfileDnsPort
  nameserver-policy:
    proxy-fixture.invalid: udp://127.0.0.1:$ProfileDnsPort
proxies:
  - name: fixture-node-a
    type: socks5
    server: 127.0.0.1
    port: $ProxyPortA
  - name: fixture-node-b
    type: socks5
    server: 127.0.0.1
    port: $ProxyPortB
proxy-groups:
  - name: GLOBAL
    type: select
    proxies:
      - fixture-node-a
      - fixture-node-b
tun:
  enable: true
  device: STCVRC-CI
  stack: gvisor
  auto-route: true
  auto-detect-interface: false
  strict-route: false
  route-address:
    - 198.18.0.0/16
rules:
  - DOMAIN-SUFFIX,$AllowName,DIRECT
  - DOMAIN-SUFFIX,$RejectName,REJECT
  - MATCH,GLOBAL
"@
    $item = @{ type='local'; name=$Name; desc='Disposable synthetic CI fixture'; url=$null; option=$null }
    [void](Invoke-CvrCommand -Command 'create_profile' -Payload @{ item=$item; fileData=$yaml })
    $profile = Get-FixtureProfile -Name $Name
    return [string]$profile.uid
}
function Get-FixtureProfile {
    param([string]$Name)
    $profiles = Invoke-CvrCommand -Command 'get_profiles'
    $found = @($profiles.items | Where-Object { $_.name -eq $Name })
    if ($found.Count -ne 1 -or -not $found[0].uid) { throw "Expected one persisted profile named $Name; found $($found.Count)." }
    $yaml = [string](Invoke-CvrCommand -Command 'read_profile_file' -Payload @{ index=[string]$found[0].uid })
    foreach ($required in @('proxy-server-nameserver:', 'nameserver-policy:', 'name: GLOBAL', 'name: fixture-node-a', 'name: fixture-node-b')) {
        if (-not $yaml.Contains($required)) { throw "Persisted $Name profile file is missing $required." }
    }
    return $found[0]
}
function Get-ProfileDnsState {
    param([string]$Uid)
    $verge = Invoke-CvrCommand -Command 'get_verge_config'
    $settings = $verge.profile_dns_settings
    if ($null -eq $settings) { $settings = $verge.profileDnsSettings }
    $entry = if ($settings) { $settings.PSObject.Properties[$Uid] } else { $null }
    if (-not $entry) { throw "CVR did not expose profile-scoped DNS override state for $Uid." }
    return $entry.Value
}
function Set-FixtureDnsOverride {
    param([string]$Uid, [bool]$Enabled, [bool]$Confirm)
    $first = Invoke-CvrCommand -Command 'set_dns_override' -Payload @{ profileUid=$Uid; enabled=$Enabled; confirmation=$null }
    $status = ([string]$first.status).ToLowerInvariant()
    if (-not $Enabled) {
        if ($status -ne 'applied') { throw "Disabling the DNS override returned $status instead of applied." }
        return $null
    }
    if ($status -ne 'confirmation_required' -or [string]$first.source -notmatch '^[0-9a-f]{64}$') {
        throw "Enabling DNS override did not request a source-bound confirmation: $($first | ConvertTo-Json -Compress -Depth 5)"
    }
    $source = [string]$first.source
    if (-not $Confirm) { return $source }
    $confirmed = Invoke-CvrCommand -Command 'set_dns_override' -Payload @{ profileUid=$Uid; enabled=$true; confirmation=$source }
    if (([string]$confirmed.status).ToLowerInvariant() -ne 'applied') { throw "Confirmed DNS override did not apply: $($confirmed | ConvertTo-Json -Compress -Depth 5)" }
    return $source
}
function Assert-ProfileDnsState {
    param([string]$Uid, [bool]$Enabled, [string]$Phase)
    $state = Get-ProfileDnsState -Uid $Uid
    if ([bool]$state.enabled -ne $Enabled) { throw "$Phase expected profile DNS override enabled=$Enabled, got $($state.enabled)." }
}
function Assert-DnsResolver {
    param([string]$Name, [string]$Address, [int]$Port, [ValidateSet('profile','app','subscription')][string]$Resolver)
    $expected = "$Resolver|$($Name.ToLowerInvariant())"
    $deadline = [DateTime]::UtcNow.AddSeconds(4)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (Test-Path -LiteralPath $script:dnsLogPath -PathType Leaf) {
            if (@(Get-Content -LiteralPath $script:dnsLogPath | Where-Object { $_.ToLowerInvariant() -eq $expected }).Count) { return }
        }
        Start-Sleep -Milliseconds 100
    }
    $observed = if (Test-Path -LiteralPath $script:dnsLogPath) { Get-Content -LiteralPath $script:dnsLogPath -Tail 20 } else { @() }
    $diagnostics = Get-DnsReceiveDiagnostics -FixtureName $Name -TargetAddress $Address -TargetPort $Port -ExpectedResolver $Resolver
    throw "DNS query $Name did not reach the expected $Resolver resolver after the TUN application request; recent resolver log: $($observed -join ' | '); diagnostics=$diagnostics"
}
function Get-GlobalNodeSelection {
    $view = Invoke-CvrCommand -Command 'get_proxy_view'
    if (-not $view.global) { throw 'The active native core did not expose the GLOBAL proxy selector.' }
    return [string]$view.global.now
}
function Assert-FixtureNodeSelection {
    param([string]$ProfileName, [string]$ExpectedNode, [string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    $actual = $null
    while ([DateTime]::UtcNow -lt $deadline) {
        $actual = Get-GlobalNodeSelection
        if ($actual -eq $ExpectedNode) { break }
        Start-Sleep -Milliseconds 300
    }
    if ($actual -ne $ExpectedNode) { throw "$Phase core selected GLOBAL=$actual, expected $ExpectedNode for $ProfileName; snapshot=$(Get-NativeStateSnapshot -Phase $Phase)." }
    $profile = Get-FixtureProfile -Name $ProfileName
    $matches = @($profile.selected | Where-Object { $_.name -eq 'GLOBAL' })
    if ($matches.Count -ne 1 -or [string]$matches[0].now -ne $ExpectedNode) {
        $persisted = @($profile.selected | ForEach-Object { [ordered]@{ group=[string]$_.name; now=[string]$_.now } } | ConvertTo-Json -Compress -Depth 4)
        throw "$Phase live core selected GLOBAL=$actual but profiles.yaml selected state was $persisted; snapshot=$(Get-NativeStateSnapshot -Phase $Phase)."
    }
}
function Select-FixtureNode {
    param([string]$Node, [string]$ProfileName)
    $selectionResult = Invoke-CvrCommand -Command 'plugin:mihomo|select_node_for_group' -Payload @{ groupName='GLOBAL'; node=$Node }
    $selectionJson = if ($null -eq $selectionResult) { 'null' } else { ConvertTo-Json -InputObject $selectionResult -Compress -Depth 8 }
    Write-Host "select_node_for_group GLOBAL=$Node result=$selectionJson."
    $recordResult = Invoke-CvrCommand -Command 'record_selected_node' -Payload @{ groupName='GLOBAL'; node=$Node }
    $recordJson = if ($null -eq $recordResult) { 'null' } else { ConvertTo-Json -InputObject $recordResult -Compress -Depth 8 }
    Write-Host "record_selected_node GLOBAL=$Node result=$recordJson."
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ((Get-GlobalNodeSelection) -eq $Node) { break }
        Start-Sleep -Milliseconds 300
    }
    Assert-FixtureNodeSelection -ProfileName $ProfileName -ExpectedNode $Node -Phase 'proxy switch'
}
function Select-FixtureProfile {
    param([string]$Uid, [string]$AllowName, [string]$RejectName, [string]$Route = 'DIRECT')
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $attempt = 0
    $outcome = $null
    $status = $null
    while ($true) {
        $attempt++
        $outcome = Invoke-CvrCommand -Command 'patch_profiles_config' -Payload @{ profiles=@{ current=$Uid } }
        if ($null -eq $outcome -or $outcome -is [array] -or -not ($outcome.PSObject.Properties.Name -contains 'status')) {
            throw "patch_profiles_config uid=$Uid returned an unexpected result shape on attempt $attempt; snapshot=$(Get-NativeStateSnapshot -Phase 'profile selection')."
        }
        $status = ([string]$outcome.status).ToLowerInvariant()
        Write-Host "patch_profiles_config uid=$Uid attempt=$attempt status=$status."
        if ($status -eq 'valid') { break }
        if ($status -ne 'busy') {
            throw "patch_profiles_config uid=$Uid returned non-retryable status=$status on attempt $attempt; snapshot=$(Get-NativeStateSnapshot -Phase 'profile selection')."
        }
        if ([DateTime]::UtcNow -ge $deadline) {
            throw "patch_profiles_config uid=$Uid remained busy for 30 seconds after $attempt attempts; snapshot=$(Get-NativeStateSnapshot -Phase 'profile selection')."
        }
        Start-Sleep -Milliseconds 500
    }
    try {
        $yaml = Wait-RuntimeRule -Rule "DOMAIN-SUFFIX,$AllowName,$Route"
        if (-not $yaml.Contains("DOMAIN-SUFFIX,$RejectName,REJECT")) { throw "Loaded profile lacks the reject rule for $RejectName." }
    } catch {
        throw "Profile selection validated (uid=$Uid, attempts=$attempt), but loaded runtime rules were not confirmed: $($_.Exception.Message) snapshot=$(Get-NativeStateSnapshot -Phase 'runtime rule wait')."
    }
}
function Assert-SelectedProfileReady {
    param([string[]]$OriginalDefaults, [string[]]$OriginalDns, [string]$Phase)
    $state = Wait-ServiceReady
    if (-not [bool]$state.tunCapable) { throw 'CVR reports no TUN capability.' }
    $serviceIdentity = Get-CvrNativeServiceProcessEvidence
    Assert-LiveCoreIdentity -ExpectedServiceProcessId $serviceIdentity.ProcessId -ExpectedServiceStartTimeUtcTicks $serviceIdentity.StartTimeUtcTicks
    Assert-FixtureRoute
    Assert-SystemRoutesRemainScoped -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase $Phase
}
function Assert-SelectedSidecarProfileReady {
    param([string[]]$OriginalDefaults, [string[]]$OriginalDns, [string]$Phase)
    $yaml = Wait-RuntimeRule -Rule 'DOMAIN-SUFFIX,native-fixture-a.invalid,DIRECT'
    if (-not $yaml.Contains('DOMAIN-SUFFIX,native-fixture-b.invalid,REJECT')) { throw "$Phase sidecar profile lacks its synthetic reject rule." }
    $state = Invoke-CvrCommand -Command 'get_runtime_state'
    if (([string]$state.mode).ToLowerInvariant() -ne 'sidecar' -or -not [bool]$state.tunCapable) { throw "$Phase recovered sidecar core is not TUN capable and ready." }
    Assert-LiveSidecarCoreIdentity
    Assert-FixtureRoute
    Assert-SystemRoutesRemainScoped -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase $Phase
}
function Test-FixtureTraffic {
    param([string]$FixtureName,[int]$DnsPort,[int]$HttpPort,[ValidateSet('profile','app','subscription')][string]$ExpectedResolver,[switch]$SkipResolverLogAssertion)
    $dnsEndpoint = Get-VerifiedRuntimeDnsEndpoint -FixtureExpectedPort $DnsPort -FixtureName $FixtureName -ExpectedResolver $ExpectedResolver
    $fake=Invoke-DnsQuery -Name $FixtureName -Address $dnsEndpoint.address -Port $dnsEndpoint.port -ExpectedResolver $ExpectedResolver
    try {
        [void](Invoke-TunHttp -FakeAddress $fake -FixtureName $FixtureName -Port $HttpPort)
    } catch {
        $failure = $_.Exception.Message
        $resolverLog = if (Test-Path -LiteralPath $script:dnsLogPath -PathType Leaf) { @(Get-Content -LiteralPath $script:dnsLogPath -Tail 12) } else { @() }
        $snapshot = Get-NativeStateSnapshot -Phase "traffic $FixtureName"
        $dnsEndpointText = '{0}:{1}' -f $dnsEndpoint.address, $dnsEndpoint.port
        throw "$failure; expectedResolver=$ExpectedResolver; dnsEndpoint=$dnsEndpointText; fakeAddress=$fake; httpEndpoint=127.0.0.1:$HttpPort; resolverLog=$($resolverLog -join ' | '); snapshot=$snapshot"
    }
    # Fake-IP A answers are allocated locally before any upstream resolver lookup.
    if ($ExpectedResolver -and -not $SkipResolverLogAssertion) {
        Assert-DnsResolver -Name $FixtureName -Address $dnsEndpoint.address -Port $dnsEndpoint.port -Resolver $ExpectedResolver
    }
    Write-Host "TUN/DNS fixture passed: $FixtureName -> $fake -> local HTTP; resolver=$ExpectedResolver; resolver-log-asserted=$(-not $SkipResolverLogAssertion)."
}

function Test-SubscriptionDnsOverrideAfterUpdate {
    param([int]$DnsPort,[int]$HttpPort,[string]$RestoreProfileUid,[string[]]$OriginalDefaults,[string[]]$OriginalDns)
    $url="http://127.0.0.1:$HttpPort/native-subscription-dns.yaml"
    [void](Invoke-CvrCommand -Command 'import_profile' -Payload @{ url=$url; option=@{} })
    $profiles=Invoke-CvrCommand -Command 'get_profiles'
    $matches=@($profiles.items | Where-Object { [string]$_.url -eq $url })
    if ($matches.Count -ne 1 -or -not $matches[0].uid) { throw "Expected one imported DNS subscription at $url." }
    $uid=[string]$matches[0].uid
    $name=[string]$matches[0].name
    Select-FixtureProfile -Uid $uid -AllowName 'native-subscription-a.invalid' -RejectName 'native-subscription-b.invalid'
    Assert-SelectedProfileReady -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase 'subscription DNS initial source'
    $initialYaml=[string](Invoke-CvrCommand -Command 'read_profile_file' -Payload @{ index=$uid })
    if (-not $initialYaml.Contains("udp://127.0.0.1:$script:profileDnsPort")) { throw 'Initial subscription did not contain the profile DNS resolver.' }
    [void](Set-FixtureDnsOverride -Uid $uid -Enabled $false -Confirm $false)
    $sourceBefore=Set-FixtureDnsOverride -Uid $uid -Enabled $true -Confirm $false
    [void](Set-FixtureDnsOverride -Uid $uid -Enabled $true -Confirm $true)
    Assert-ProfileDnsState -Uid $uid -Enabled $true -Phase 'subscription DNS override before refresh'
    Test-FixtureTraffic -FixtureName 'subscription-before.native-subscription-a.invalid' -DnsPort $DnsPort -HttpPort $HttpPort -ExpectedResolver 'app'

    Set-Content -LiteralPath $script:subscriptionDnsStatePath -Value ([string]$script:subscriptionDnsPort) -NoNewline -Encoding ascii
    [void](Invoke-CvrCommand -Command 'update_profile' -Payload @{ index=$uid; option=$null })
    $updatedProfile=Get-FixtureProfile -Name $name
    $updatedYaml=[string](Invoke-CvrCommand -Command 'read_profile_file' -Payload @{ index=$uid })
    if (-not $updatedYaml.Contains("udp://127.0.0.1:$script:subscriptionDnsPort")) { throw 'Subscription update did not persist the changed DNS resolver.' }
    $sourceAfter=Set-FixtureDnsOverride -Uid $uid -Enabled $true -Confirm $false
    if (-not $sourceAfter -or $sourceAfter -eq $sourceBefore) { throw 'Changed subscription DNS did not produce a new source-bound override confirmation.' }
    Assert-ProfileDnsState -Uid $uid -Enabled $false -Phase 'subscription DNS update'
    Test-FixtureTraffic -FixtureName 'subscription-after.native-subscription-a.invalid' -DnsPort $DnsPort -HttpPort $HttpPort -ExpectedResolver 'subscription'
    Assert-SelectedProfileReady -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase 'subscription DNS update'
    Select-FixtureProfile -Uid $RestoreProfileUid -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
    Assert-FixtureNodeSelection -ProfileName 'native-fixture-a' -ExpectedNode 'fixture-node-a' -Phase 'subscription DNS restore'
    Assert-SelectedProfileReady -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase 'subscription DNS restore'
    Write-Host "CVR 2.5.10 reset the DNS override after subscription DNS changed; profile traffic used subscription resolver on port $script:subscriptionDnsPort."
}

function Start-SshFixtureServer {
    param([string]$KeyPath, [int]$TargetPort)
    $buildRoot = Join-Path $env:RUNNER_TEMP 'stcvrc-source-built'
    $coreSource = Join-Path $buildRoot 'core'
    $go = Join-Path $buildRoot 'go\bin\go.exe'
    $fixtureSource = Join-Path $env:PR_SOURCE 'tools\network-lab\ssh_fixture.go'
    $coreModulePath = Join-Path $coreSource 'go.mod'
    $verifiedCandidateModfile = Join-Path $coreSource '.ci-build.mod'
    $verifiedCandidateModsum = Join-Path $coreSource '.ci-build.sum'
    if (-not (Test-Path -LiteralPath $go -PathType Leaf) -or
        -not (Test-Path -LiteralPath $coreModulePath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $verifiedCandidateModfile -PathType Leaf) -or
        -not (Test-Path -LiteralPath $verifiedCandidateModsum -PathType Leaf)) {
        throw 'The exact source-build Go tool, core module, or candidate module overlay pair is missing for the loopback SSH fixture.'
    }
    $expectedCandidateModfileSha = [string]$build.modfile_sha256
    $expectedCandidateModsumSha = [string]$build.modsum_sha256
    if ($expectedCandidateModfileSha -notmatch '^[0-9a-f]{64}$' -or
        $expectedCandidateModsumSha -notmatch '^[0-9a-f]{64}$') {
        throw 'The fresh build report has no valid candidate module overlay hashes for the loopback SSH fixture.'
    }
    $actualCandidateModfileSha = (Get-FileHash -LiteralPath $verifiedCandidateModfile -Algorithm SHA256).Hash.ToLowerInvariant()
    $actualCandidateModsumSha = (Get-FileHash -LiteralPath $verifiedCandidateModsum -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualCandidateModfileSha -cne $expectedCandidateModfileSha -or
        $actualCandidateModsumSha -cne $expectedCandidateModsumSha) {
        throw 'The candidate module overlay changed after the verified source build.'
    }
    if (-not (Test-Path -LiteralPath $fixtureSource -PathType Leaf)) { throw 'The loopback SSH fixture source is missing.' }

    $fixtureRoot = Join-Path $env:RUNNER_TEMP ('stcvrc-ssh-fixture-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $fixtureRoot | Out-Null
    $fixtureExe = Join-Path $fixtureRoot 'ssh-fixture.exe'
    $envNames = @('GOPATH','GOMODCACHE','GOCACHE','GOBIN','GOTOOLCHAIN','GOENV','GOWORK','GOTELEMETRY','CGO_ENABLED','GOAMD64','GOMAXPROCS','GOFLAGS')
    $savedEnv = @{}
    foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    try {
        $env:GOPATH = Join-Path $buildRoot 'gopath'
        $env:GOMODCACHE = Join-Path $buildRoot 'gomodcache'
        $env:GOCACHE = Join-Path $buildRoot 'gocache'
        $env:GOBIN = Join-Path $buildRoot 'bin'
        $env:GOTOOLCHAIN = 'local'
        $env:GOENV = 'off'
        $env:GOWORK = 'off'
        $env:GOTELEMETRY = 'off'
        $env:CGO_ENABLED = '0'
        $env:GOAMD64 = 'v1'
        $env:GOMAXPROCS = '2'
        $env:GOFLAGS = '-mod=readonly -p=2'
        $buildArgs = @('-C', $coreSource, 'build', "-modfile=$verifiedCandidateModfile", '-mod=readonly', '-trimpath', '-o', $fixtureExe, $fixtureSource)
        & $go @buildArgs
        if ($LASTEXITCODE -ne 0) { throw "Fresh-source SSH fixture build failed with exit code $LASTEXITCODE." }
    } finally {
        foreach ($name in $envNames) {
            if ($null -eq $savedEnv[$name]) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') }
            else { [Environment]::SetEnvironmentVariable($name, [string]$savedEnv[$name], 'Process') }
        }
    }

    $readyPath = Join-Path $fixtureRoot 'ready.txt'
    $stdoutPath = Join-Path $fixtureRoot 'stdout.log'
    $stderrPath = Join-Path $fixtureRoot 'stderr.log'
    $process = Start-Process -FilePath $fixtureExe -ArgumentList @("--key-file=$KeyPath", "--target-port=$TargetPort", "--ready-file=$readyPath") -WorkingDirectory $fixtureRoot -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while ([DateTime]::UtcNow -lt $deadline -and -not (Test-Path -LiteralPath $readyPath -PathType Leaf)) {
        if ($process.HasExited) {
            $stderr = if (Test-Path -LiteralPath $stderrPath) { [IO.File]::ReadAllText($stderrPath) } else { '' }
            throw "Loopback SSH fixture exited before ready (code $($process.ExitCode)): $stderr"
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $readyPath -PathType Leaf)) {
        if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
        $stderr = if (Test-Path -LiteralPath $stderrPath) { [IO.File]::ReadAllText($stderrPath) } else { '' }
        throw "Loopback SSH fixture did not become ready: $stderr"
    }
    $port = 0
    if (-not [int]::TryParse([IO.File]::ReadAllText($readyPath).Trim(), [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        throw 'Loopback SSH fixture returned an invalid listener port.'
    }
    return [pscustomobject]@{ Root=$fixtureRoot; Process=$process; Port=$port; StdoutPath=$stdoutPath; StderrPath=$stderrPath }
}

function Test-GeoDatabaseSyncThroughValidation {
    param([string]$ProfileUid)
    $appHome = [string](Invoke-CvrCommand -Command 'get_app_dir')
    if (-not $appHome) { throw 'get_app_dir returned an empty app home.' }
    $appGeoPath = Join-Path $appHome 'GeoSite.dat'
    $serviceUsers = Join-Path $serviceData 'users'
    if (-not (Test-Path -LiteralPath $serviceUsers -PathType Container)) { throw "Service runtime users directory is absent: $serviceUsers" }
    $runtimeFiles = @(Get-ChildItem -LiteralPath $serviceUsers -Filter 'GeoSite.dat' -File -Recurse -ErrorAction Stop |
        Where-Object { $_.Directory.Name -eq 'runtime' })
    if ($runtimeFiles.Count -ne 1) { throw "Expected one service runtime GeoSite.dat, found $($runtimeFiles.Count)." }
    $runtimeGeoPath = $runtimeFiles[0].FullName

    $appGeoExisted = Test-Path -LiteralPath $appGeoPath -PathType Leaf
    $originalAppBytes = $null
    $originalAppText = $null
    $originalAppWriteTime = $null
    if ($appGeoExisted) {
        $originalAppBytes = [IO.File]::ReadAllBytes($appGeoPath)
        $originalAppText = [Convert]::ToBase64String($originalAppBytes)
        $originalAppWriteTime = [IO.File]::GetLastWriteTimeUtc($appGeoPath)
    }
    $originalRuntimeBytes = [IO.File]::ReadAllBytes($runtimeGeoPath)
    $originalRuntimeText = [Convert]::ToBase64String($originalRuntimeBytes)
    $originalRuntimeWriteTime = [IO.File]::GetLastWriteTimeUtc($runtimeGeoPath)

    $seedBytes = [Text.Encoding]::UTF8.GetBytes('stcvrc-geo-seed-' + [Guid]::NewGuid().ToString('N'))
    $updatedBytes = [Text.Encoding]::UTF8.GetBytes('stcvrc-geo-service-update-' + [Guid]::NewGuid().ToString('N'))
    $seedText = [Convert]::ToBase64String($seedBytes)
    $updatedText = [Convert]::ToBase64String($updatedBytes)
    try {
        if (-not $appGeoExisted) { [IO.File]::WriteAllBytes($appGeoPath, $seedBytes) }
        [IO.File]::WriteAllBytes($runtimeGeoPath, $updatedBytes)
        [IO.File]::SetLastWriteTimeUtc($appGeoPath, [DateTime]::UtcNow.AddHours(-2))
        [IO.File]::SetLastWriteTimeUtc($runtimeGeoPath, [DateTime]::UtcNow.AddMinutes(-1))

        # Profile validation performs service-to-app GEO synchronization before loading the profile.
        Select-FixtureProfile -Uid $ProfileUid -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
        $appBytes = [IO.File]::ReadAllBytes($appGeoPath)
        if ([Convert]::ToBase64String($appBytes) -cne $updatedText) {
            throw 'Profile validation did not sync the newer service runtime GeoSite.dat bytes to app home.'
        }
        Write-Host 'CVR 2.5.10 synced a synthetic changed GeoSite.dat marker from service runtime to app home before profile validation.'
    } finally {
        try {
            if ($appGeoExisted) {
                if (-not (Test-Path -LiteralPath $appGeoPath -PathType Leaf)) {
                    [IO.File]::WriteAllBytes($appGeoPath, $originalAppBytes)
                    [IO.File]::SetLastWriteTimeUtc($appGeoPath, $originalAppWriteTime)
                } else {
                    $appCurrentText = [Convert]::ToBase64String([IO.File]::ReadAllBytes($appGeoPath))
                    if ($appCurrentText -ceq $updatedText) {
                        [IO.File]::WriteAllBytes($appGeoPath, $originalAppBytes)
                    } elseif ($appCurrentText -cne $originalAppText) {
                        Add-Failure 'GEO app-home cleanup refused to overwrite bytes that differ from the original and synthetic marker.'
                    }
                    if ($appCurrentText -ceq $updatedText -or $appCurrentText -ceq $originalAppText) {
                        [IO.File]::SetLastWriteTimeUtc($appGeoPath, $originalAppWriteTime)
                    }
                }
            } elseif (Test-Path -LiteralPath $appGeoPath -PathType Leaf) {
                $appCurrentText = [Convert]::ToBase64String([IO.File]::ReadAllBytes($appGeoPath))
                if ($appCurrentText -ceq $seedText -or $appCurrentText -ceq $updatedText) {
                    Remove-Item -LiteralPath $appGeoPath -Force -ErrorAction Stop
                } else {
                    Add-Failure 'GEO app-home cleanup refused to remove bytes that differ from the synthetic markers.'
                }
            }
        } catch { Add-Failure "GEO app-home cleanup: $($_.Exception.Message)" }

        try {
            if (-not (Test-Path -LiteralPath $runtimeGeoPath -PathType Leaf)) {
                [IO.File]::WriteAllBytes($runtimeGeoPath, $originalRuntimeBytes)
                [IO.File]::SetLastWriteTimeUtc($runtimeGeoPath, $originalRuntimeWriteTime)
            } else {
                $runtimeCurrentText = [Convert]::ToBase64String([IO.File]::ReadAllBytes($runtimeGeoPath))
                if ($runtimeCurrentText -ceq $updatedText) {
                    [IO.File]::WriteAllBytes($runtimeGeoPath, $originalRuntimeBytes)
                } elseif ($runtimeCurrentText -cne $originalRuntimeText) {
                    Add-Failure 'GEO service-runtime cleanup refused to overwrite bytes that differ from the original and synthetic marker.'
                }
                if ($runtimeCurrentText -ceq $updatedText -or $runtimeCurrentText -ceq $originalRuntimeText) {
                    [IO.File]::SetLastWriteTimeUtc($runtimeGeoPath, $originalRuntimeWriteTime)
                }
            }
        } catch { Add-Failure "GEO service-runtime cleanup: $($_.Exception.Message)" }
    }
}

function Test-SshPrivateKeyInServiceMode {
    param(
        [int]$DnsPort,
        [int]$HttpPort,
        [int]$ProfileDnsPort,
        [string]$RestoreProfileUid,
        [string[]]$OriginalDefaults,
        [string[]]$OriginalDns
    )
    $appHome = [string](Invoke-CvrCommand -Command 'get_app_dir')
    if (-not $appHome) { throw 'get_app_dir returned an empty app home.' }
    $profileName = 'native-service-ssh-fixture'
    $fixtureName = 'service-ssh-fixture.invalid'
    $rejectName = 'service-ssh-reject.invalid'
    # CVR stages local SSH assets relative to the profile YAML's parent directory.
    $profileDirectory = Join-Path $appHome 'profiles'
    if (-not (Test-Path -LiteralPath $profileDirectory -PathType Container)) { throw 'The CVR profile config directory is absent.' }
    $keyPath = Join-Path $profileDirectory ('stcvrc-ci-' + [Guid]::NewGuid().ToString('N') + '.pem')
    $keyYamlPath = $keyPath.Replace('\', '/')
    $fixture = $null
    $sshUid = $null
    $keyHash = $null
    $stagedKeyPath = $null
    try {
        $fixture = Start-SshFixtureServer -KeyPath $keyPath -TargetPort $HttpPort
        $keyHash = (Get-FileHash -LiteralPath $keyPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:fixtureSshKeyHash = $keyHash
        $script:fixtureSshKeyAlias = "cvr-$keyHash"
        $sshPort = [int]$fixture.Port
        $controllerPort = Get-FreeTcpPort
        $yaml = @"
mode: rule
log-level: info
allow-lan: false
bind-address: 127.0.0.1
external-controller: 127.0.0.1:$controllerPort
ipv6: false
dns:
  enable: true
  listen: 127.0.0.1:$DnsPort
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 127.0.0.1
  nameserver:
    - udp://127.0.0.1:$ProfileDnsPort
  proxy-server-nameserver:
    - udp://127.0.0.1:$ProfileDnsPort
  nameserver-policy:
    ${fixtureName}: udp://127.0.0.1:$ProfileDnsPort
proxies:
  - name: service-ssh-fixture
    type: ssh
    server: 127.0.0.1
    port: $sshPort
    username: stcvrc-fixture
    private-key: '$keyYamlPath'
proxy-groups:
  - name: GLOBAL
    type: select
    proxies:
      - service-ssh-fixture
tun:
  enable: true
  device: STCVRC-CI
  stack: gvisor
  auto-route: true
  auto-detect-interface: false
  strict-route: false
  route-address:
    - 198.18.0.0/16
rules:
  - DOMAIN-SUFFIX,$fixtureName,GLOBAL
  - DOMAIN-SUFFIX,$rejectName,REJECT
  - MATCH,REJECT
"@
        $item = @{ type='local'; name=$profileName; desc='Disposable synthetic SSH service fixture'; url=$null; option=$null }
        [void](Invoke-CvrCommand -Command 'create_profile' -Payload @{ item=$item; fileData=$yaml })
        $profiles = Invoke-CvrCommand -Command 'get_profiles'
        $matches = @($profiles.items | Where-Object { $_.name -eq $profileName })
        if ($matches.Count -ne 1 -or -not $matches[0].uid) { throw "Expected one persisted service SSH fixture profile; found $($matches.Count)." }
        $sshUid = [string]$matches[0].uid

        Select-FixtureProfile -Uid $sshUid -AllowName $fixtureName -RejectName $rejectName -Route 'GLOBAL'
        Assert-SelectedProfileReady -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase '2.5.10 service SSH private-key fixture'
        $serviceIdentity = Get-CvrNativeServiceProcessEvidence
        Assert-LiveCoreIdentity -ExpectedServiceProcessId $serviceIdentity.ProcessId -ExpectedServiceStartTimeUtcTicks $serviceIdentity.StartTimeUtcTicks
        $serviceUsers = Join-Path $serviceData 'users'
        if (-not (Test-Path -LiteralPath $serviceUsers -PathType Container)) { throw "Service runtime users directory is absent: $serviceUsers" }
        $runtimeDirectories = @(Get-ServiceRuntimeDirectories -ServiceUsersPath $serviceUsers | ForEach-Object { $_.FullName })
        $runtimeConfigs = @(
            foreach ($runtimeDirectory in $runtimeDirectories) {
                $serviceConfigPath = Join-Path $runtimeDirectory 'config.yaml'
                if (Test-Path -LiteralPath $serviceConfigPath -PathType Leaf) {
                    $serviceRuntimeYaml = [IO.File]::ReadAllText($serviceConfigPath)
                    [pscustomobject]@{
                        Directory = $runtimeDirectory
                        Yaml = $serviceRuntimeYaml
                        PrivateKeyLines = @($serviceRuntimeYaml -split '\r?\n' | Where-Object { $_ -match '^\s*private-key:' })
                        AssetMatches = [regex]::Matches($serviceRuntimeYaml, 'cvr-[0-9a-f]{64}')
                    }
                }
            }
        )
        $rewrittenConfigs = @(
            foreach ($runtimeConfig in $runtimeConfigs) {
                if ($runtimeConfig.PrivateKeyLines.Count -ne 1) { continue }
                if ($runtimeConfig.AssetMatches.Count -ne 1) { continue }
                $runtimeConfig
            }
        )
        $safePrivateKeyLines = @(
            foreach ($runtimeConfig in $runtimeConfigs) {
                foreach ($line in $runtimeConfig.PrivateKeyLines) {
                    if ($line -match 'cvr-[0-9a-f]{64}') {
                        "private-key: <service-runtime>/$($Matches[0])"
                    } elseif ($line -match [regex]::Escape($keyPath) -or $line -match [regex]::Escape($keyYamlPath)) {
                        "private-key: '<fixture-key>'"
                    } else {
                        'private-key: <other-or-empty>'
                    }
                }
            }
        )
        if ($rewrittenConfigs.Count -ne 1) {
            throw "Service runtime private-key rewrite failed; runtime-config-count=$($runtimeConfigs.Count); rewritten-config-count=$($rewrittenConfigs.Count); private-key-lines=$($safePrivateKeyLines -join ' | '); alias-count=0; private-key-alias-count=unavailable."
        }
        $runtimeMatch = $rewrittenConfigs[0]
        $runtimeDirectory = [string]$runtimeMatch.Directory
        $serviceRuntimeYaml = [string]$runtimeMatch.Yaml
        $privateKeyLines = @($runtimeMatch.PrivateKeyLines)
        $assetMatches = [regex]::Matches($serviceRuntimeYaml, 'cvr-[0-9a-f]{64}')
        if ($privateKeyLines.Count -ne 1 -or $assetMatches.Count -ne 1) {
            throw "Service runtime private-key rewrite failed; private-key-lines=$($safePrivateKeyLines -join ' | '); alias-count=$($assetMatches.Count); private-key-alias-count=unavailable."
        }
        $assetAlias = $assetMatches[0].Value
        $privateKeyAliasMatches = [regex]::Matches($privateKeyLines[0], 'cvr-[0-9a-f]{64}')
        $script:fixtureSshKeyAlias = $assetAlias
        if ($privateKeyAliasMatches.Count -ne 1 -or $privateKeyAliasMatches[0].Value -cne $assetAlias) {
            throw "Service runtime private-key rewrite failed; private-key-lines=$($safePrivateKeyLines -join ' | '); alias-count=$($assetMatches.Count); private-key-alias-count=$($privateKeyAliasMatches.Count)."
        }
        if ($serviceRuntimeYaml.Contains($keyPath) -or $serviceRuntimeYaml.Contains($keyYamlPath)) { throw 'Service runtime retained the app-home SSH key source path instead of a staged alias.' }

        $stagedKeyPath = Join-Path $runtimeDirectory $assetAlias
        if (-not (Test-Path -LiteralPath $stagedKeyPath -PathType Leaf)) { throw "Expected one staged service SSH key for alias $assetAlias." }
        if ((Get-FileHash -LiteralPath $stagedKeyPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $keyHash) {
            throw 'The staged service SSH private key does not match the generated app-home key.'
        }

        try {
            Test-FixtureTraffic -FixtureName $fixtureName -DnsPort $DnsPort -HttpPort $HttpPort -ExpectedResolver 'profile' -SkipResolverLogAssertion
        } catch {
            $fixtureTrafficFailure = $_.Exception.Message
            try {
                [void](Stop-StcvrcSshFixtureProcess -Fixture $fixture -TimeoutSeconds 5)
                $fixtureDiagnostics = if (Test-Path -LiteralPath $fixture.StderrPath -PathType Leaf) { @(Get-Content -LiteralPath $fixture.StderrPath -Tail 8) } else { @() }
            } catch {
                $fixtureDiagnostics = @('SSH_FIXTURE_DIAGNOSTICS_UNAVAILABLE')
            }
            throw "$fixtureTrafficFailure; sshFixtureDiagnostics=$($fixtureDiagnostics -join ',')"
        }
        Write-Host 'CVR 2.5.10 service core carried synthetic HTTP traffic through exact-key loopback SSH authentication.'
    } finally {
        if ($sshUid) {
            try {
                Select-FixtureProfile -Uid $RestoreProfileUid -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
                [void](Invoke-CvrCommand -Command 'delete_profile' -Payload @{ index=$sshUid })
            } catch { Add-Failure "SSH fixture profile cleanup: $($_.Exception.Message)" }
        }
        if (Test-Path -LiteralPath $keyPath -PathType Leaf) {
            try { Remove-Item -LiteralPath $keyPath -Force -ErrorAction Stop }
            catch { Add-Failure "SSH source-key cleanup: $($_.Exception.Message)" }
        }
        if ($fixture -and $fixture.Root) {
            try {
                $cleanup = Remove-StcvrcSshFixture -Fixture $fixture -TimeoutSeconds 5
                if (-not $cleanup.ProcessExited -or -not $cleanup.ExecutableRemoved -or -not $cleanup.DirectoryRemoved) { throw 'SSH fixture cleanup receipt is incomplete.' }
                Write-Host "SSH fixture cleanup verified: process_exited=true executable_removed=true directory_removed=true pid=$($cleanup.ProcessId) exit_code=$($cleanup.ExitCode) attempts=$($cleanup.DeleteAttempts)"
            } catch { Add-Failure "SSH fixture directory cleanup: $($_.Exception.Message)" }
        }
    }
}
function Test-RejectedFixture {
    param(
        [string]$FixtureName,
        [string]$AllowedControlName,
        [int]$DnsPort,
        [int]$HttpPort,
        [string[]]$OriginalDefaults,
        [string[]]$OriginalDns,
        [ValidateSet('profile','app','subscription')][string]$ExpectedResolver,
        [string]$Phase
    )
    $beforeControlName = 'pre-' + [Guid]::NewGuid().ToString('N') + '.' + $AllowedControlName
    Test-FixtureTraffic -FixtureName $beforeControlName -DnsPort $DnsPort -HttpPort $HttpPort -ExpectedResolver $ExpectedResolver
    Assert-SelectedProfileReady -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase "$Phase positive control before reject"
    $routeBefore = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction Stop |
        ForEach-Object { "$($_.DestinationPrefix)|$($_.InterfaceIndex)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
    if (-not $routeBefore.Count) { throw "No synthetic route before $Phase reject probe." }

    $expectedRejections = @(
        [System.Net.Sockets.SocketError]::ConnectionRefused,
        [System.Net.Sockets.SocketError]::ConnectionReset,
        [System.Net.Sockets.SocketError]::ConnectionAborted,
        [System.Net.Sockets.SocketError]::NetworkReset
    )
    $dnsEndpoint = Get-VerifiedRuntimeDnsEndpoint -FixtureExpectedPort $DnsPort -FixtureName $FixtureName -ExpectedResolver $ExpectedResolver
    $fake = Invoke-DnsQuery -Name $FixtureName -Address $dnsEndpoint.address -Port $dnsEndpoint.port -ExpectedResolver $ExpectedResolver
    $client = [Net.Sockets.TcpClient]::new()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $rejection = $null
    $probeFailure = $null
    $responseBytes = 0
    try {
        $connectTask = $client.ConnectAsync([Net.IPAddress]::Parse($fake), $HttpPort)
        if (-not $connectTask.Wait(2000)) { throw "$Phase reject probe timed out during TCP setup." }
        $stream = $client.GetStream()
        $stream.ReadTimeout = 2000
        $stream.WriteTimeout = 2000
        $crlf = [string][char]13 + [char]10
        $request = [Text.Encoding]::ASCII.GetBytes('GET / HTTP/1.1' + $crlf + "Host: $FixtureName" + $crlf + 'Connection: close' + $crlf + $crlf)
        $stream.Write($request, 0, $request.Length)
        $responseBuffer = New-Object byte[] 1
        $responseBytes = $stream.Read($responseBuffer, 0, $responseBuffer.Length)
        if ($responseBytes -eq 0) { $rejection = 'EOF' }
        else { $probeFailure = "$Phase REJECT probe received application response data." }
    } catch [System.AggregateException] {
        $socketException = $_.Exception.GetBaseException()
        if ($socketException -is [System.Net.Sockets.SocketException]) {
            $socketError = [System.Net.Sockets.SocketError]$socketException.SocketErrorCode
            if ($expectedRejections -contains $socketError) { $rejection = $socketError }
            else { $probeFailure = "$Phase REJECT probe returned unclassified socket result: $socketError" }
        } else { $probeFailure = "$Phase REJECT probe failed: $($socketException.GetType().FullName)" }
    } catch [System.IO.IOException] {
        $socketException = $_.Exception.GetBaseException()
        if ($socketException -is [System.Net.Sockets.SocketException]) {
            $socketError = [System.Net.Sockets.SocketError]$socketException.SocketErrorCode
            if ($expectedRejections -contains $socketError) { $rejection = $socketError }
            else { $probeFailure = "$Phase REJECT probe returned unclassified socket result: $socketError" }
        } else { $probeFailure = "$Phase REJECT probe failed: $($socketException.GetType().FullName)" }
    } catch [System.Net.Sockets.SocketException] {
        $socketError = [System.Net.Sockets.SocketError]$_.Exception.SocketErrorCode
        if ($expectedRejections -contains $socketError) { $rejection = $socketError }
        else { $probeFailure = "$Phase REJECT probe returned unclassified socket result: $socketError" }
    } catch {
        $probeFailure = $_.Exception.Message
    } finally {
        $watch.Stop()
        $client.Dispose()
    }
    if (-not $probeFailure -and -not $rejection) { $probeFailure = "$Phase REJECT probe had no classified result." }
    if (-not $probeFailure -and $expectedRejections -notcontains $rejection -and $rejection -ne 'EOF') {
        $probeFailure = "$Phase returned an unclassified REJECT result: $rejection"
    }
    if (-not $probeFailure -and $responseBytes -ne 0) { $probeFailure = "$Phase REJECT probe returned $responseBytes application response bytes." }
    if ($watch.ElapsedMilliseconds -ge 2000) { $probeFailure = "$Phase REJECT response was not quick: $($watch.ElapsedMilliseconds) ms." }

    $phaseFailures = [Collections.Generic.List[string]]::new()
    if ($probeFailure) { $phaseFailures.Add("negative application probe: $probeFailure") }
    try {
        Assert-SelectedProfileReady -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase "$Phase after reject"
        $routeAfter = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction Stop |
            ForEach-Object { "$($_.DestinationPrefix)|$($_.InterfaceIndex)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
        if (@(Compare-Object -ReferenceObject $routeBefore -DifferenceObject $routeAfter).Count) {
            $phaseFailures.Add("$Phase reject probe changed the synthetic route.")
        }
    } catch { $phaseFailures.Add("post-reject service/route check: $($_.Exception.Message)") }
    try {
        $afterControlName = 'post-' + [Guid]::NewGuid().ToString('N') + '.' + $AllowedControlName
        Test-FixtureTraffic -FixtureName $afterControlName -DnsPort $DnsPort -HttpPort $HttpPort -ExpectedResolver $ExpectedResolver
        Assert-SelectedProfileReady -OriginalDefaults $OriginalDefaults -OriginalDns $OriginalDns -Phase "$Phase positive control after reject"
        $routeAfterControl = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction Stop |
            ForEach-Object { "$($_.DestinationPrefix)|$($_.InterfaceIndex)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
        if (@(Compare-Object -ReferenceObject $routeBefore -DifferenceObject $routeAfterControl).Count) {
            $phaseFailures.Add("$Phase positive control changed the synthetic route.")
        }
    } catch { $phaseFailures.Add("post-reject positive control: $($_.Exception.Message)") }
    if ($phaseFailures.Count) { throw "$Phase REJECT acceptance failed: $($phaseFailures -join ' | ')" }
    Write-Host "$Phase application REJECT returned $rejection with $responseBytes response bytes in $($watch.ElapsedMilliseconds) ms; service/core identity, route and positive control remained valid."
}

$baselineDefaults = @(Get-DefaultRouteSnapshot)
$baselineDns = @(Get-PhysicalDnsSnapshot)
if (@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction SilentlyContinue).Count) { throw 'Clean-runner precondition failed: synthetic route already exists.' }
$script:cdp=$null; $script:cdpId=0; $script:guiProcess=$null; $script:guiProcessId=0; $script:devtoolsPort=0; $gui=$null; $server=$null; $script:guiNativeJob=$null; $script:serverNativeJob=$null
$devtoolsPort=Get-FreeTcpPort; $script:devtoolsPort=$devtoolsPort; $httpPort=Get-FreeTcpPort
$dnsPort=[int]$nativePortPlan.coreDnsPort; $profileDnsPort=[int]$nativePortPlan.profileDnsPort; $appDnsPort=[int]$nativePortPlan.appDnsPort
$script:dnsPort=$dnsPort; $script:profileDnsPort=$profileDnsPort; $script:appDnsPort=$appDnsPort
$proxyPortA=Get-FreeTcpPort; $proxyPortB=Get-FreeTcpPort
$subscriptionDnsPort=[int]$nativePortPlan.subscriptionDnsPort; $subscriptionControllerPort=Get-FreeTcpPort
$script:subscriptionDnsPort=$subscriptionDnsPort
$script:subscriptionDnsStatePath=Join-Path $env:RUNNER_TEMP "stcvrc-native-subscription-dns-$Phase.txt"
if (Test-Path -LiteralPath $script:subscriptionDnsStatePath) { throw 'Refusing a preexisting subscription DNS fixture state file.' }
Set-Content -LiteralPath $script:subscriptionDnsStatePath -Value ([string]$profileDnsPort) -NoNewline -Encoding ascii
$script:dnsLogPath=Join-Path $env:RUNNER_TEMP "stcvrc-native-dns-$Phase.log"
if (Test-Path -LiteralPath $script:dnsLogPath) { Remove-Item -LiteralPath $script:dnsLogPath -Force }
$serverPath=Join-Path $env:RUNNER_TEMP 'stcvrc-native-fixture-server.py'
$script:serverStdoutPath=Join-Path $env:RUNNER_TEMP "stcvrc-native-server-$Phase.stdout.log"
$script:serverStderrPath=Join-Path $env:RUNNER_TEMP "stcvrc-native-server-$Phase.stderr.log"
$env:STCVRC_NATIVE_SERVER_STDOUT=$script:serverStdoutPath
$env:STCVRC_NATIVE_SERVER_STDERR=$script:serverStderrPath
$script:nativeReadyReceiptPath=Join-Path $env:RUNNER_TEMP ("stcvrc-native-ready-" + $Phase + "-" + [Guid]::NewGuid().ToString('N') + ".json")
if (Test-Path -LiteralPath $script:nativeReadyReceiptPath) { throw 'Refusing a preexisting native UDP readiness receipt.' }
$env:STCVRC_NATIVE_READY_RECEIPT=$script:nativeReadyReceiptPath
function Test-CvrNativeServerConhostRow {
    param([Parameter(Mandatory)][object]$Process,[Parameter(Mandatory)][int]$RootProcessId,[Parameter(Mandatory)][long]$RootStartedFileTimeUtc,[Parameter(Mandatory)][string]$ExpectedConhostPath)
    try {
        if([string]$Process.Name -ine 'conhost.exe' -or [uint32]$Process.ParentProcessId -ne [uint32]$RootProcessId -or $Process.CreationDate -isnot [DateTime]){return $false}
        $actual=[IO.Path]::GetFullPath([string]$Process.ExecutablePath);$expected=[IO.Path]::GetFullPath($ExpectedConhostPath)
        if(-not [StringComparer]::OrdinalIgnoreCase.Equals($actual,$expected)){return $false}
        $item=Get-Item -LiteralPath $actual -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){return $false}
        $created=ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $Process.CreationDate
        return ([long]$created -ge ([long]$RootStartedFileTimeUtc-10))
    }catch{return $false}
}

function Assert-CvrNativeServerJobIdentity {
    param(
        [Parameter(Mandatory)][object]$NativeProcess,
        [Parameter(Mandatory)][object]$Receipt,
        [Parameter(Mandatory)][string]$ExpectedPythonPath,
        [Parameter(Mandatory)][string]$ExpectedPythonSha256
    )
    $rootPid = [int]$NativeProcess.Job.RootProcessId
    if ($rootPid -le 0 -or [int]$Receipt.serverPid -ne $rootPid) {
        throw 'Native fixture readiness receipt is not bound to the contained server process.'
    }
    $jobSnapshot = Get-CvrNativeJobProcessSnapshot -NativeProcess $NativeProcess
    $rootExited = [bool]$jobSnapshot.RootExited
    $active = [uint64]$jobSnapshot.ActiveProcesses
    if ($rootExited -or $active -ne 1 -or $active -eq [uint32]::MaxValue) {
        $failureReason = 'unknown'
        $jobQuery = 'unknown'
        switch -CaseSensitive ([string]$jobSnapshot.FailureReason) {
            'none' { $failureReason = 'none'; $jobQuery = 'ok' }
            'job-query' { $failureReason = 'job-query'; $jobQuery = 'failed' }
        }
        $receiptRootPidMatch = ([int]$Receipt.serverPid -eq $rootPid)
        $pidListStatus='unknown';$pidListStable=$false;$pidListCount=0;$pidListAssigned=0;$pidListRootOccurrences=0
        $rootIdentity=$false;$rootCreationTime=$false;$extraParentInList=$false;$extraCreationTime=$false;$extraIdentityReverified=$false
        $pinnedPythonExtras=0;$systemConhostExtras=0;$otherExtras=0;$unknownExtras=0
        try {
            $pidListBefore=Get-CvrNativeJobProcessIdSnapshot -NativeProcess $NativeProcess
            switch -CaseSensitive ([string]$pidListBefore.FailureReason) {
                'none' {$pidListStatus='complete'} 'job-query' {$pidListStatus='job-query'} 'incomplete' {$pidListStatus='incomplete'}
                'invalid' {$pidListStatus='invalid'} 'race' {$pidListStatus='race'} 'root-exited' {$pidListStatus='root-exited'} 'root-missing' {$pidListStatus='root-missing'} default {$pidListStatus='unknown'}
            }
            if ([bool]$pidListBefore.Complete -and [bool]$pidListBefore.Stable) {
                $diagIds=@($pidListBefore.ProcessIds | ForEach-Object {[uint32]$_});$pidListCount=$diagIds.Count;$pidListAssigned=[int]$pidListBefore.AssignedCount;$pidListRootOccurrences=[int]$pidListBefore.RootOccurrences
                if ($diagIds.Count -gt 0 -and $diagIds.Count -eq [int]$pidListBefore.ListCount -and $diagIds.Count -eq [int]$pidListBefore.AssignedCount -and [uint64]$diagIds.Count -eq $active -and ($diagIds -contains [uint32]$rootPid) -and $pidListRootOccurrences -eq 1) {
                    $diagFilter=[String]::Join(' OR ',@($diagIds | ForEach-Object { 'ProcessId='+[string][uint32]$_ }))
                    $diagRows=@(Get-CimInstance -ClassName Win32_Process -Filter $diagFilter -OperationTimeoutSec 5 -ErrorAction Stop);$diagRowsByPid=@{};$diagDuplicateRows=$false
                    foreach($diagRow in $diagRows){$diagRowPid=[uint32]$diagRow.ProcessId;if($diagRowsByPid.ContainsKey($diagRowPid)){$diagDuplicateRows=$true}else{$diagRowsByPid[$diagRowPid]=$diagRow}}
                    if(-not $diagDuplicateRows -and $diagRows.Count -eq $diagIds.Count -and $diagRowsByPid.ContainsKey([uint32]$rootPid)){
                        $diagRootRow=$diagRowsByPid[[uint32]$rootPid];$candidateRootIdentity=$false;$candidateRootTime=$false;$diagRootCreated=[long]0
                        try{$diagRootPath=[IO.Path]::GetFullPath([string]$diagRootRow.ExecutablePath);$diagExpectedPython=[IO.Path]::GetFullPath($ExpectedPythonPath);$diagRootItem=Get-Item -LiteralPath $diagRootPath -Force -ErrorAction Stop
                            $candidateRootIdentity=([string]$diagRootRow.Name -ieq 'python.exe' -and (($diagRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and [StringComparer]::OrdinalIgnoreCase.Equals($diagRootPath,$diagExpectedPython) -and (Get-FileHash -LiteralPath $diagRootPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -ceq $ExpectedPythonSha256.ToLowerInvariant())
                            if($diagRootRow.CreationDate -is [DateTime]){$diagRootCreated=ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $diagRootRow.CreationDate;$candidateRootTime=([Math]::Abs([long]$diagRootCreated-[long]$NativeProcess.Job.StartedUtc.ToFileTimeUtc()) -le 10)}
                        }catch{}
                        $candidateParentInList=$true;$candidateCreationTime=$true;$candidatePython=0;$candidateConhost=0;$candidateOther=0;$candidateUnknown=0;$diagConhostExpected=[IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\conhost.exe'))
                        foreach($diagId in $diagIds){
                            if([uint32]$diagId -eq [uint32]$rootPid){continue}
                            if(-not $diagRowsByPid.ContainsKey([uint32]$diagId)){$candidateUnknown++;$candidateParentInList=$false;$candidateCreationTime=$false;continue}
                            $diagChild=$diagRowsByPid[[uint32]$diagId];$diagParentInList=$false;$diagChildTime=$false;try{$diagParentInList=([uint32]$diagChild.ParentProcessId -eq [uint32]$rootPid)}catch{}
                            if($diagChild.CreationDate -is [DateTime]){try{$diagChildCreated=ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $diagChild.CreationDate;$diagChildTime=([long]$diagChildCreated -ge ([long]$diagRootCreated-10))}catch{}};if(-not $diagParentInList){$candidateParentInList=$false};if(-not $diagChildTime){$candidateCreationTime=$false}
                            $diagChildPath='';$diagChildNoReparse=$false;try{$diagChildPath=[IO.Path]::GetFullPath([string]$diagChild.ExecutablePath);$diagChildItem=Get-Item -LiteralPath $diagChildPath -Force -ErrorAction Stop;$diagChildNoReparse=(($diagChildItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)}catch{}
                            if([string]$diagChild.Name -ieq 'python.exe' -and $diagChildNoReparse -and [StringComparer]::OrdinalIgnoreCase.Equals($diagChildPath,$diagExpectedPython) -and $diagParentInList -and $diagChildTime){try{if((Get-FileHash -LiteralPath $diagChildPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -ceq $ExpectedPythonSha256.ToLowerInvariant()){$candidatePython++}else{$candidateOther++}}catch{$candidateUnknown++}}
                            elseif((Test-CvrNativeServerConhostRow -Process $diagChild -RootProcessId $rootPid -RootStartedFileTimeUtc ([long]$NativeProcess.Job.StartedUtc.ToFileTimeUtc()) -ExpectedConhostPath $diagConhostExpected) -and $diagParentInList -and $diagChildTime){$candidateConhost++}else{$candidateOther++}
                        }
                        $pidListAfter=Get-CvrNativeJobProcessIdSnapshot -NativeProcess $NativeProcess;$afterIds=@($pidListAfter.ProcessIds | ForEach-Object {[uint32]$_})
                        $sameIds=([bool]$pidListAfter.Complete -and [bool]$pidListAfter.Stable -and $afterIds.Count -eq $diagIds.Count -and [int]$pidListAfter.AssignedCount -eq $pidListAssigned -and [int]$pidListAfter.ListCount -eq $pidListCount -and [int]$pidListAfter.RootOccurrences -eq 1 -and [uint32]$pidListAfter.ActiveBefore -eq [uint32]$pidListBefore.ActiveBefore -and [uint32]$pidListAfter.ActiveAfter -eq [uint32]$pidListBefore.ActiveAfter)
                        if($sameIds){foreach($diagId in $diagIds){if($afterIds -notcontains [uint32]$diagId){$sameIds=$false;break}}}
                        if($sameIds -and $active -eq 2 -and $candidateConhost -eq 1 -and $candidateOther -eq 0 -and $candidateUnknown -eq 0){
                            $verifyFilter=[String]::Join(' OR ',@($diagIds | ForEach-Object {'ProcessId='+[string][uint32]$_}))
                            $verifyRows=@(Get-CimInstance -ClassName Win32_Process -Filter $verifyFilter -OperationTimeoutSec 5 -ErrorAction Stop);$verifyByPid=@{};$dup=$false
                            foreach($vrow in $verifyRows){$vpid=[uint32]$vrow.ProcessId;if($verifyByPid.ContainsKey($vpid)){$dup=$true}else{$verifyByPid[$vpid]=$vrow}}
                            $vroot=$false;$vchild=$false
                            if(-not $dup -and $verifyRows.Count -eq 2 -and $verifyByPid.ContainsKey([uint32]$rootPid)){
                                $vr=$verifyByPid[[uint32]$rootPid]
                                try{$vpath=[IO.Path]::GetFullPath([string]$vr.ExecutablePath);$ve=[IO.Path]::GetFullPath($ExpectedPythonPath);$vi=Get-Item -LiteralPath $vpath -Force -ErrorAction Stop
                                    $vt=$false;if($vr.CreationDate -is [DateTime]){$vc=ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $vr.CreationDate;$vt=([Math]::Abs([long]$vc-[long]$NativeProcess.Job.StartedUtc.ToFileTimeUtc()) -le 10)}
                                    $vroot=([string]$vr.Name -ieq 'python.exe' -and (($vi.Attributes -band [IO.FileAttributes]::ReparsePoint)-eq 0) -and [StringComparer]::OrdinalIgnoreCase.Equals($vpath,$ve) -and (Get-FileHash -LiteralPath $vpath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -ceq $ExpectedPythonSha256.ToLowerInvariant() -and $vt)
                                }catch{}
                                $childId=@($diagIds | Where-Object {[uint32]$_ -ne [uint32]$rootPid})
                                if($childId.Count -eq 1 -and $verifyByPid.ContainsKey([uint32]$childId[0])){$vchild=Test-CvrNativeServerConhostRow -Process $verifyByPid[[uint32]$childId[0]] -RootProcessId $rootPid -RootStartedFileTimeUtc ([long]$NativeProcess.Job.StartedUtc.ToFileTimeUtc()) -ExpectedConhostPath $diagConhostExpected}
                            }
                            $last=Get-CvrNativeJobProcessIdSnapshot -NativeProcess $NativeProcess;$lastIds=@($last.ProcessIds | ForEach-Object {[uint32]$_})
                            $lastSame=([bool]$last.Complete -and [bool]$last.Stable -and $lastIds.Count -eq 2 -and [int]$last.ListCount -eq 2 -and [int]$last.AssignedCount -eq 2 -and [int]$last.RootOccurrences -eq 1 -and [uint32]$last.ActiveBefore -eq 2 -and [uint32]$last.ActiveAfter -eq 2)
                            if($lastSame){foreach($diagId in $diagIds){if($lastIds -notcontains [uint32]$diagId){$lastSame=$false;break}}}
                            $lastJob=Get-CvrNativeJobProcessSnapshot -NativeProcess $NativeProcess
                            $extraIdentityReverified=($vroot -and $vchild -and $lastSame -and -not [bool]$lastJob.RootExited -and [uint64]$lastJob.ActiveProcesses -eq 2 -and [string]$lastJob.FailureReason -ceq 'none')
                        }
                        if($sameIds -and $extraIdentityReverified){$pidListStable=$true;$pidListStatus='complete';$rootIdentity=$candidateRootIdentity;$rootCreationTime=$candidateRootTime;$extraParentInList=$candidateParentInList;$extraCreationTime=$candidateCreationTime;$pinnedPythonExtras=$candidatePython;$systemConhostExtras=$candidateConhost;$otherExtras=$candidateOther;$unknownExtras=$candidateUnknown}else{$pidListStatus='race';$unknownExtras=[Math]::Max(0,$diagIds.Count-1)}
                    }else{$pidListStatus='cim-query';$unknownExtras=[Math]::Max(0,$diagIds.Count-1)}
                }else{$pidListStatus='root-missing';$unknownExtras=[Math]::Max(0,$diagIds.Count-1)}
            }else{$pidListCount=[int]$pidListBefore.ListCount;$pidListAssigned=[int]$pidListBefore.AssignedCount;$pidListRootOccurrences=[int]$pidListBefore.RootOccurrences}
        }catch{
            if($pidListStatus -ceq 'complete'){$pidListStatus='cim-query'}else{$pidListStatus='unknown'};$pidListStable=$false;$rootIdentity=$false;$rootCreationTime=$false;$extraParentInList=$false;$extraCreationTime=$false;$pinnedPythonExtras=0;$systemConhostExtras=0;$otherExtras=0
            if($pidListCount -gt 1){$unknownExtras=$pidListCount-1}
        }
        $acceptedConhost=($active -eq 2 -and [string]$jobSnapshot.FailureReason -ceq 'none' -and $pidListStatus -ceq 'complete' -and $pidListStable -and $pidListCount -eq 2 -and $pidListAssigned -eq 2 -and $pidListRootOccurrences -eq 1 -and $rootIdentity -and $rootCreationTime -and $extraParentInList -and $extraCreationTime -and $extraIdentityReverified -and $pinnedPythonExtras -eq 0 -and $systemConhostExtras -eq 1 -and $otherExtras -eq 0 -and $unknownExtras -eq 0)
        try { Write-Host ("STCVRC_DIAG native-server-job-root rootExited={0} activeProcesses={1} jobQuery={2} failure={3} receiptRootPidMatch={4} pidListStatus={5} pidListStable={6} assigned={7} listed={8} rootOccurrences={9} rootIdentity={10} rootCreationTime={11} extraParentInList={12} extraCreationTime={13} extraIdentityReverified={14} acceptedConhost={15} pinnedPythonExtras={16} systemConhostExtras={17} otherExtras={18} unknownExtras={19}" -f $rootExited.ToString().ToLowerInvariant(),$active,$jobQuery,$failureReason,$receiptRootPidMatch.ToString().ToLowerInvariant(),$pidListStatus,$pidListStable.ToString().ToLowerInvariant(),$pidListAssigned,$pidListCount,$pidListRootOccurrences,$rootIdentity.ToString().ToLowerInvariant(),$rootCreationTime.ToString().ToLowerInvariant(),$extraParentInList.ToString().ToLowerInvariant(),$extraCreationTime.ToString().ToLowerInvariant(),$extraIdentityReverified.ToString().ToLowerInvariant(),$acceptedConhost.ToString().ToLowerInvariant(),$pinnedPythonExtras,$systemConhostExtras,$otherExtras,$unknownExtras) } catch {}
        if(-not $acceptedConhost){throw 'Native fixture server Job Object does not prove the expected live root.'}
    }
    $rows = @(Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$rootPid" -OperationTimeoutSec 5 -ErrorAction Stop)
    if ($rows.Count -ne 1 -or [int]$rows[0].ProcessId -ne $rootPid -or [string]$rows[0].Name -ine 'python.exe') {
        throw 'Native fixture server process identity is unavailable.'
    }
    $actualPath = [IO.Path]::GetFullPath([string]$rows[0].ExecutablePath)
    $expectedPath = [IO.Path]::GetFullPath($ExpectedPythonPath)
    $item = Get-Item -LiteralPath $actualPath -Force -ErrorAction Stop
    if ((($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
        -not [StringComparer]::OrdinalIgnoreCase.Equals($actualPath,$expectedPath)) {
        throw 'Native fixture server executable path differs from the selected runner Python.'
    }
    $actualSha = (Get-FileHash -LiteralPath $actualPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($actualSha -cne $ExpectedPythonSha256.ToLowerInvariant()) {
        throw 'Native fixture server executable digest changed after launch.'
    }
    if ($rows[0].CreationDate -isnot [DateTime]) {
        throw 'Native fixture server CIM creation time is not a .NET DateTime.'
    }
    $actualCreated = ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $rows[0].CreationDate
    $expectedCreated = [long]$NativeProcess.Job.StartedUtc.ToFileTimeUtc()
    $createdDifference = [Math]::Abs($actualCreated - $expectedCreated)
    if ($createdDifference -gt 10) {
        throw 'Native fixture server creation time differs from its Job Object root.'
    }
    Write-Host "STCVRC_NATIVE_SERVER_READY role=fixture-server identity=verified activeProcesses=$active creationDeltaTicks=$createdDifference result=PASS"
}
foreach ($path in @($script:serverStdoutPath,$script:serverStderrPath)) {
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
}
$serverCode=@'
import json, os, socket, sys, tempfile, threading
sys.stdout = open(os.environ['STCVRC_NATIVE_SERVER_STDOUT'], 'w', encoding='utf-8', buffering=1)
sys.stderr = open(os.environ['STCVRC_NATIVE_SERVER_STDERR'], 'w', encoding='utf-8', buffering=1)
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.dirname(os.environ["STCVRC_NATIVE_UDP_PORTS_SCRIPT"]))
from windows_native_udp_ports import bind_dns_fixture_sockets
HTTP_PORT=int(os.environ["STCVRC_NATIVE_HTTP_PORT"])
SUBSCRIPTION_CONTROLLER_PORT=int(os.environ["STCVRC_NATIVE_SUBSCRIPTION_CONTROLLER_PORT"])
CORE_DNS_PORT=int(os.environ["STCVRC_NATIVE_CORE_DNS_PORT"])
PROXY_PORT_A=int(os.environ["STCVRC_NATIVE_PROXY_PORT_A"])
PROXY_PORT_B=int(os.environ["STCVRC_NATIVE_PROXY_PORT_B"])
SUBSCRIPTION_DNS_STATE=os.environ["STCVRC_NATIVE_SUBSCRIPTION_DNS_STATE"]
DNS_LOG=os.environ["STCVRC_NATIVE_DNS_LOG"]
READY_RECEIPT=os.environ["STCVRC_NATIVE_READY_RECEIPT"]
LOG_LOCK=threading.Lock()
class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def do_GET(self):
        if self.path == "/native-subscription-dns.yaml":
            with open(SUBSCRIPTION_DNS_STATE,encoding="ascii") as state:
                upstream_port=state.read().strip()
            body=f"""mode: rule
log-level: info
allow-lan: false
bind-address: 127.0.0.1
external-controller: 127.0.0.1:{SUBSCRIPTION_CONTROLLER_PORT}
ipv6: false
dns:
  enable: true
  listen: 127.0.0.1:{CORE_DNS_PORT}
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 127.0.0.1
  nameserver:
    - udp://127.0.0.1:{upstream_port}
  proxy-server-nameserver:
    - udp://127.0.0.1:{upstream_port}
  nameserver-policy:
    proxy-fixture.invalid: udp://127.0.0.1:{upstream_port}
proxies:
  - name: fixture-node-a
    type: socks5
    server: 127.0.0.1
    port: {PROXY_PORT_A}
  - name: fixture-node-b
    type: socks5
    server: 127.0.0.1
    port: {PROXY_PORT_B}
proxy-groups:
  - name: GLOBAL
    type: select
    proxies:
      - fixture-node-a
      - fixture-node-b
tun:
  enable: true
  device: STCVRC-CI
  stack: gvisor
  auto-route: true
  auto-detect-interface: false
  strict-route: false
  route-address:
    - 198.18.0.0/16
rules:
  - DOMAIN-SUFFIX,native-subscription-a.invalid,DIRECT
  - DOMAIN-SUFFIX,native-subscription-b.invalid,REJECT
  - MATCH,GLOBAL
""".encode("ascii")
            self.send_response(200); self.send_header("Content-Type","application/yaml")
            self.send_header("Content-Length",str(len(body))); self.send_header("Connection","close")
            self.end_headers(); self.wfile.write(body)
            print("SUBSCRIPTION port="+upstream_port,flush=True)
            return
        host=self.headers.get("Host","").split(":",1)[0]
        body=("native-fixture:"+host).encode("ascii","strict")
        self.send_response(200); self.send_header("Content-Type","text/plain")
        self.send_header("Content-Length",str(len(body))); self.send_header("Connection","close")
        self.end_headers(); self.wfile.write(body)
    def log_message(self,fmt,*args): print("HTTP "+(fmt%args),flush=True)
http_server=HTTPServer(("127.0.0.1",HTTP_PORT),Handler)
dns_sockets,dns_collisions=bind_dns_fixture_sockets(os.environ["STCVRC_NATIVE_PORT_PLAN"])
PROFILE_DNS_PORT=int(dns_sockets["profileDnsPort"].getsockname()[1])
APP_DNS_PORT=int(dns_sockets["appDnsPort"].getsockname()[1])
SUBSCRIPTION_DNS_PORT=int(dns_sockets["subscriptionDnsPort"].getsockname()[1])
native_plan=json.loads(Path(os.environ["STCVRC_NATIVE_PORT_PLAN"]).read_text(encoding="utf-8"))
if int(native_plan["coreDnsPort"]) != CORE_DNS_PORT:
    raise RuntimeError("The native core DNS endpoint changed during fixture startup.")
for name, sock in dns_sockets.items():
    if int(native_plan[name]) != int(sock.getsockname()[1]):
        raise RuntimeError("The persisted native DNS plan does not match a bound fixture socket.")
if dns_collisions:
    print("Native DNS UDP plan collision recovered: "+",".join(dns_collisions),flush=True)
def dns_server(sock,label):
    while True:
        packet,peer=sock.recvfrom(4096)
        if len(packet)<17: continue
        end=12; labels=[]
        while end<len(packet) and packet[end]!=0:
            length=packet[end]; labels.append(packet[end+1:end+1+length].decode("ascii","replace"))
            end += 1+length
        if end+5>len(packet): continue
        qname=".".join(labels).lower()
        end += 5
        with LOG_LOCK:
            with open(DNS_LOG,"a",encoding="utf-8") as log: log.write(label+"|"+qname+chr(10))
        response=packet[:2]+bytes.fromhex("8180")+packet[4:6]+bytes.fromhex("000100000000")
        response+=packet[12:end]+bytes.fromhex("c00c000100010000000500047f000001")
        sock.sendto(response,peer)
threading.Thread(target=dns_server,args=(dns_sockets["profileDnsPort"],"profile"),daemon=True).start()
threading.Thread(target=dns_server,args=(dns_sockets["appDnsPort"],"app"),daemon=True).start()
threading.Thread(target=dns_server,args=(dns_sockets["subscriptionDnsPort"],"subscription"),daemon=True).start()
receipt={"schemaVersion":1,"serverPid":os.getpid()}
for name in ("coreDnsPort","profileDnsPort","appDnsPort","subscriptionDnsPort"):
    receipt[name]=int(native_plan[name])
receipt_path=Path(READY_RECEIPT)
receipt_temporary=None
try:
    with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",dir=str(receipt_path.parent),prefix=receipt_path.name+".",suffix=".tmp",delete=False) as output:
        receipt_temporary=Path(output.name)
        json.dump(receipt,output,separators=(",",":"))
    os.replace(receipt_temporary,receipt_path)
    receipt_temporary=None
finally:
    if receipt_temporary is not None and receipt_temporary.exists():
        receipt_temporary.unlink()
http_server.serve_forever()
'@
[IO.File]::WriteAllText($serverPath,$serverCode,[Text.UTF8Encoding]::new($false))
$env:STCVRC_NATIVE_HTTP_PORT=[string]$httpPort
$env:STCVRC_NATIVE_PROFILE_DNS_PORT=[string]$profileDnsPort
$env:STCVRC_NATIVE_APP_DNS_PORT=[string]$appDnsPort
$env:STCVRC_NATIVE_SUBSCRIPTION_DNS_PORT=[string]$subscriptionDnsPort
$env:STCVRC_NATIVE_SUBSCRIPTION_CONTROLLER_PORT=[string]$subscriptionControllerPort
$env:STCVRC_NATIVE_CORE_DNS_PORT=[string]$dnsPort
$env:STCVRC_NATIVE_PROXY_PORT_A=[string]$proxyPortA
$env:STCVRC_NATIVE_PROXY_PORT_B=[string]$proxyPortB
$env:STCVRC_NATIVE_SUBSCRIPTION_DNS_STATE=$script:subscriptionDnsStatePath
$env:STCVRC_NATIVE_DNS_LOG=$script:dnsLogPath
$python=(Get-Command python.exe -ErrorAction Stop).Source
$python = [IO.Path]::GetFullPath($python)
$pythonItem = Get-Item -LiteralPath $python -Force -ErrorAction Stop
if ((($pythonItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'Selected runner Python path is a reparse point.' }
$pythonSha = (Get-FileHash -LiteralPath $python -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
if ($pythonSha -notmatch '^[0-9a-f]{64}$') { throw 'Selected runner Python identity is invalid.' }
$serverWatch = [Diagnostics.Stopwatch]::StartNew()
$script:serverNativeJob = Start-CvrNativeJobProcess -Role 'fixture-server' -FilePath $python -ExpectedSha256 $pythonSha -ArgumentList @('-u',$serverPath) -WorkingDirectory (Get-Location).ProviderPath -DeadlineWatch $serverWatch -DeadlineMilliseconds 600000 -CleanupTimeoutMilliseconds 10000
try {
    $server = [Diagnostics.Process]::GetProcessById([int]$script:serverNativeJob.Job.RootProcessId)
    $script:serverProcess = $server
    $nativePortPlan = Wait-StcvrcNativePortPlanReady -PlanPath $env:STCVRC_NATIVE_PORT_PLAN -ReceiptPath $script:nativeReadyReceiptPath -Process $server -TimeoutSeconds 10
    $serverReceipt = Get-Content -LiteralPath $script:nativeReadyReceiptPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-CvrNativeServerJobIdentity -NativeProcess $script:serverNativeJob -Receipt $serverReceipt -ExpectedPythonPath $python -ExpectedPythonSha256 $pythonSha
    $dnsPort = [int]$nativePortPlan.coreDnsPort
    $profileDnsPort = [int]$nativePortPlan.profileDnsPort
    $appDnsPort = [int]$nativePortPlan.appDnsPort
    $subscriptionDnsPort = [int]$nativePortPlan.subscriptionDnsPort
    $script:dnsPort = $dnsPort
    $script:profileDnsPort = $profileDnsPort
    $script:appDnsPort = $appDnsPort
    $script:subscriptionDnsPort = $subscriptionDnsPort
    Set-Content -LiteralPath $script:subscriptionDnsStatePath -Value ([string]$profileDnsPort) -NoNewline -Encoding ascii
    Write-Host 'Native UDP readiness receipt matched the bound sockets and persisted port plan.'
    [void](Invoke-TunHttp -FakeAddress '127.0.0.1' -FixtureName 'fixture-server-health.invalid' -Port $httpPort)
    Write-Host 'Synthetic fixture HTTP server passed its direct-loopback health check.'
    if ($Phase -eq 'recovery') {
        Install-CvrRecoveryService -CorePreimagePath $RecoveryServiceCorePreimagePath
    }
    $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=$devtoolsPort"
    $guiRole = "gui-$expectedVersion"
    $guiWatch = [Diagnostics.Stopwatch]::StartNew()
    $script:guiNativeJob = Start-CvrNativeJobProcess -Role $guiRole -FilePath $guiPath -ExpectedSha256 $expectedGuiSha -ArgumentList @() -WorkingDirectory (Get-Location).ProviderPath -DeadlineWatch $guiWatch -DeadlineMilliseconds 600000 -CleanupTimeoutMilliseconds 10000 -VisibleWindow
    $gui = [Diagnostics.Process]::GetProcessById([int]$script:guiNativeJob.Job.RootProcessId)
    $script:guiProcess=$gui; $script:guiProcessId=[int]$gui.Id
    $script:guiProcessStartTimeUtcTicks = $null
    try {
        $gui.Refresh()
        if (-not $gui.HasExited) { $script:guiProcessStartTimeUtcTicks = [long]$gui.StartTime.ToUniversalTime().Ticks }
    } catch {}
    Initialize-CvrNativeGuiWindowProbe
    $deadline=[DateTime]::UtcNow.AddSeconds(40)
    $null=Wait-CvrNativeGuiWindowReady -Process $gui -ExpectedProcessStartTimeUtcTicks ([long]$script:guiProcessStartTimeUtcTicks) -DeadlineUtc $deadline
    Write-Host "Native GUI window shown: $($gui.MainWindowTitle); pid=$($gui.Id)."
    $target=$null; $deadline=[DateTime]::UtcNow.AddSeconds(35)
    while ([DateTime]::UtcNow -lt $deadline) {
        try { $targets=@(Invoke-RestMethod -Uri "http://127.0.0.1:$devtoolsPort/json/list" -TimeoutSec 2); $target=$targets | Where-Object { $_.type -eq 'page' -and $_.webSocketDebuggerUrl } | Select-Object -First 1; if ($target) { break } } catch { Start-Sleep -Milliseconds 500 }
        Start-Sleep -Milliseconds 500
    }
    if (-not $target) { throw 'GUI WebView2 DevTools page was unavailable; real Tauri commands cannot be asserted.' }
    $script:cdp=[Net.WebSockets.ClientWebSocket]::new()
    Connect-CvrWebSocketWithDeadline -Socket $script:cdp -Uri ([Uri]$target.webSocketDebuggerUrl) -DeadlineUtc ([DateTime]::UtcNow.AddSeconds(20))
    $deadline=[DateTime]::UtcNow.AddSeconds(15); $ipcReady=$false; $ipcFailureReason='command-error'
    while ([DateTime]::UtcNow -lt $deadline) {
        try {
            $null=Invoke-CvrCommand -Command 'get_runtime_state' -DeadlineUtc $deadline
            $ipcReady=$true
            break
        } catch {
            if ($_.Exception -is [TimeoutException]) { $ipcFailureReason='timeout' } else { $ipcFailureReason='command-error' }
            $remainingMs=($deadline-[DateTime]::UtcNow).TotalMilliseconds
            if ($remainingMs -gt 0) { Start-Sleep -Milliseconds ([int][Math]::Min(500,[Math]::Ceiling($remainingMs))) }
        }
    }
    if (-not $ipcReady) { throw "Visible GUI did not expose functioning Tauri commands over WebView2 (stage=webview-ipc reason=$ipcFailureReason)." }

    if ($Phase -eq 'seed') {
        try {
            Assert-GlobalUiModesOff -Phase '2.5.8 profile/config seed'
            $uidA=Add-FixtureProfile -Name 'native-fixture-a' -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid' -DnsPort $dnsPort -ProfileDnsPort $profileDnsPort -ControllerPort (Get-FreeTcpPort) -ProxyPortA $proxyPortA -ProxyPortB $proxyPortB
            $uidB=Add-FixtureProfile -Name 'native-fixture-b' -AllowName 'native-fixture-b.invalid' -RejectName 'native-fixture-a.invalid' -DnsPort $dnsPort -ProfileDnsPort $profileDnsPort -ControllerPort (Get-FreeTcpPort) -ProxyPortA $proxyPortA -ProxyPortB $proxyPortB
            Select-FixtureProfile -Uid $uidA -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
            Assert-LiveSidecarCoreIdentity
            Select-FixtureNode -Node 'fixture-node-a' -ProfileName 'native-fixture-a'
            Select-FixtureProfile -Uid $uidB -AllowName 'native-fixture-b.invalid' -RejectName 'native-fixture-a.invalid'
            Select-FixtureNode -Node 'fixture-node-b' -ProfileName 'native-fixture-b'
            Select-FixtureProfile -Uid $uidA -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-a' -ExpectedNode 'fixture-node-a' -Phase '2.5.8 pre-update seed'
            Start-CvrService
            $seedFailure = $null
            try {
                [void](Invoke-CvrCommand -Command 'patch_verge_config' -Payload @{ payload=@{ enable_tun_mode=$true } })
                [void](Invoke-CvrRestartCore -Phase '2.5.8 pre-update TUN baseline')
                Assert-SelectedProfileReady -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase '2.5.8 pre-update TUN baseline'
                Test-FixtureTraffic -FixtureName 'baseline-2.5.8.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'profile'
                Write-Host '2.5.8 pre-update sidecar DNS/TUN/HTTP baseline passed.'
            } catch {
                $seedFailure = $_.Exception.Message
            } finally {
                try {
                    [void](Invoke-CvrCommand -Command 'patch_verge_config' -Payload @{ payload=@{ enable_tun_mode=$false } })
                } catch {
                    Add-Failure "2.5.8 pre-update TUN cleanup (disable): $($_.Exception.Message)"
                }
                try {
                    [void](Invoke-CvrRestartCore -Phase '2.5.8 pre-update TUN cleanup')
                } catch {
                    Add-Failure "2.5.8 pre-update TUN cleanup (restart): $($_.Exception.Message)"
                }
                try {
                    Assert-GlobalUiModesOff -Phase '2.5.8 pre-update TUN cleanup'
                } catch {
                    Add-Failure "2.5.8 pre-update TUN cleanup (UI state): $($_.Exception.Message)"
                }
                try {
                    Assert-SystemRoutesRemainScoped -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase '2.5.8 pre-update TUN cleanup'
                } catch {
                    Add-Failure "2.5.8 pre-update TUN cleanup (route scope): $($_.Exception.Message)"
                }
                try {
                    if (@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/16' -ErrorAction SilentlyContinue).Count) { throw '2.5.8 pre-update TUN cleanup left the synthetic route installed.' }
                } catch {
                    Add-Failure "2.5.8 pre-update TUN cleanup (synthetic route): $($_.Exception.Message)"
                }
            }
            if ($seedFailure) { throw $seedFailure }
            Write-Host '2.5.8 seeded two valid local profiles and persisted distinct GLOBAL selections before the 2.5.10 update.'
            Invoke-CvrNativeServiceIntentReplayAcceptance
        } catch { Add-Failure "2.5.8 profile/config seed: $($_.Exception.Message)" }
    } elseif ($Phase -eq 'recovery') {
        try {
            Start-CvrService
            Assert-GlobalUiModesOff -Phase '2.5.8 functional recovery'
            $profiles = Invoke-CvrCommand -Command 'get_profiles'
            $profileA = Get-FixtureProfile -Name 'native-fixture-a'
            $profileB = Get-FixtureProfile -Name 'native-fixture-b'
            if ([string]$profiles.current -ne [string]$profileA.uid) { throw "Recovered CVR current profile is $($profiles.current), expected native-fixture-a ($($profileA.uid))." }
            Select-FixtureProfile -Uid ([string]$profileA.uid) -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-a' -ExpectedNode 'fixture-node-a' -Phase '2.5.8 recovery'
            Select-FixtureProfile -Uid ([string]$profileB.uid) -AllowName 'native-fixture-b.invalid' -RejectName 'native-fixture-a.invalid'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-b' -ExpectedNode 'fixture-node-b' -Phase '2.5.8 recovery'
            Select-FixtureProfile -Uid ([string]$profileA.uid) -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-a' -ExpectedNode 'fixture-node-a' -Phase '2.5.8 recovery'
            $runtime = Get-RuntimeYaml
            if (-not $runtime.Contains('proxy-server-nameserver:') -or -not $runtime.Contains('nameserver-policy:')) { throw 'Recovered 2.5.8 core did not load the persisted profile DNS configuration.' }
            Assert-ProfileDnsState -Uid ([string]$profileA.uid) -Enabled $true -Phase '2.5.8 recovery'
[void](Invoke-CvrCommand -Command 'patch_verge_config' -Payload @{ payload=@{ enable_tun_mode=$true } })
            [void](Invoke-CvrRestartCore -Phase '2.5.8 functional recovery TUN')
            Assert-SelectedProfileReady -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase '2.5.8 functional recovery TUN'
            Test-FixtureTraffic -FixtureName 'recovery.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'app'
            Write-Host '2.5.8 recovery launched the verified GUI and custom core, loaded preserved profiles/config, restored its GLOBAL selector, and passed synthetic DNS/TUN/HTTP traffic.'
            Request-CvrGuiExit
        } catch { Add-Failure "2.5.8 functional recovery: $($_.Exception.Message)" }
    } else {
        try {
            Start-CvrService
        } catch {
            Add-Failure "Tauri service start: $($_.Exception.Message)"
        }

        try {
            Assert-GlobalUiModesOff -Phase '2.5.10 service exercise'
            $profileA=Get-FixtureProfile -Name 'native-fixture-a'
            $profileB=Get-FixtureProfile -Name 'native-fixture-b'
            $uidA=[string]$profileA.uid; $uidB=[string]$profileB.uid
            $profiles=Invoke-CvrCommand -Command 'get_profiles'
            if ([string]$profiles.current -ne $uidA) { throw "The 2.5.10 update did not preserve current profile A: $($profiles.current)." }
            Select-FixtureProfile -Uid $uidA -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-a' -ExpectedNode 'fixture-node-a' -Phase '2.5.8 to 2.5.10 update'
            [void](Invoke-CvrCommand -Command 'patch_verge_config' -Payload @{ payload=@{ enable_tun_mode=$true } })
            [void](Invoke-CvrRestartCore -Phase 'native TUN service startup')
            Assert-SelectedProfileReady -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase 'native TUN service startup'

            $appDns = @{ dns=@{ enable=$true; 'enhanced-mode'='fake-ip'; 'fake-ip-range'='198.18.0.1/16'; 'default-nameserver'=@('127.0.0.1'); nameserver=@("udp://127.0.0.1:$appDnsPort") } }
            [void](Invoke-CvrCommand -Command 'save_dns_config' -Payload @{ dnsConfig=$appDns })
            $dnsFile=[string](Invoke-CvrCommand -Command 'get_dns_config_content')
            if (-not $dnsFile.Contains("127.0.0.1:$appDnsPort")) { throw 'CVR did not persist the synthetic app DNS configuration.' }

            Test-SubscriptionDnsOverrideAfterUpdate -DnsPort $dnsPort -HttpPort $httpPort -RestoreProfileUid $uidA -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns
            [void](Set-FixtureDnsOverride -Uid $uidA -Enabled $false -Confirm $false)
            Assert-ProfileDnsState -Uid $uidA -Enabled $false -Phase 'profile A DNS off'
            Test-FixtureTraffic -FixtureName 'dns-off.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'profile'

            $sourceA=Set-FixtureDnsOverride -Uid $uidA -Enabled $true -Confirm $false
            [void](Set-FixtureDnsOverride -Uid $uidA -Enabled $true -Confirm $true)
            Assert-ProfileDnsState -Uid $uidA -Enabled $true -Phase 'profile A DNS on after confirmation'
            Test-FixtureTraffic -FixtureName 'dns-on.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'app'
            [void](Set-FixtureDnsOverride -Uid $uidA -Enabled $false -Confirm $false)
            Assert-ProfileDnsState -Uid $uidA -Enabled $false -Phase 'profile A DNS disabled after enable'
            Test-FixtureTraffic -FixtureName 'dns-off-after-on.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'profile'
            $sourceAAfterToggle=Set-FixtureDnsOverride -Uid $uidA -Enabled $true -Confirm $false
            if ($sourceAAfterToggle -ne $sourceA) { throw 'Profile A DNS confirmation digest changed without a source configuration change.' }
            [void](Set-FixtureDnsOverride -Uid $uidA -Enabled $true -Confirm $true)
            Assert-ProfileDnsState -Uid $uidA -Enabled $true -Phase 'profile A DNS re-enabled after toggle'
            Test-FixtureTraffic -FixtureName 'dns-reenabled-after-toggle.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'app'
            Write-Host "DNS override confirmation source bound to profile A: $sourceA."

            Select-FixtureProfile -Uid $uidB -AllowName 'native-fixture-b.invalid' -RejectName 'native-fixture-a.invalid'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-b' -ExpectedNode 'fixture-node-b' -Phase 'profile B restore after update'
            [void](Set-FixtureDnsOverride -Uid $uidB -Enabled $false -Confirm $false)
            $sourceB=Set-FixtureDnsOverride -Uid $uidB -Enabled $true -Confirm $false
            if (-not $sourceB) { throw 'Profile B DNS override did not request its own confirmation.' }
            if ($sourceA -eq $sourceB) { throw 'DNS confirmation source was not bound to the selected profile and source configuration.' }
            Assert-ProfileDnsState -Uid $uidB -Enabled $false -Phase 'profile B independently remains off'
            Test-FixtureTraffic -FixtureName 'dns-off.native-fixture-b.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'profile'
            Test-RejectedFixture -FixtureName 'native-fixture-a.invalid' -AllowedControlName 'native-fixture-b.invalid' -DnsPort $dnsPort -HttpPort $httpPort -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -ExpectedResolver profile -Phase 'profile B application reject'

            Select-FixtureProfile -Uid $uidA -AllowName 'native-fixture-a.invalid' -RejectName 'native-fixture-b.invalid'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-a' -ExpectedNode 'fixture-node-a' -Phase 'switch back to profile A'
            Assert-ProfileDnsState -Uid $uidA -Enabled $true -Phase 'profile A state after switching profiles'
            Test-FixtureTraffic -FixtureName 'dns-reenabled.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'app'
            Test-RejectedFixture -FixtureName 'native-fixture-b.invalid' -AllowedControlName 'native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -ExpectedResolver app -Phase 'profile A application reject'

            [void](Invoke-CvrRestartCore -Phase 'service core restart')
            Assert-SelectedProfileReady -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase 'service core restart'
            Assert-FixtureNodeSelection -ProfileName 'native-fixture-a' -ExpectedNode 'fixture-node-a' -Phase 'core restart'
            Assert-ProfileDnsState -Uid $uidA -Enabled $true -Phase 'core restart'
            Test-FixtureTraffic -FixtureName 'dns-restart.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'app'
            Write-Host 'DNS override on/off/confirmation, per-profile separation, GLOBAL selector restore, and TUN/DNS/HTTP all passed on the fresh custom core.'
        } catch { Add-Failure "2.5.10 DNS/profile/TUN acceptance: $($_.Exception.Message)" }

        if ($uidA) {
            try {
                Test-GeoDatabaseSyncThroughValidation -ProfileUid $uidA
            } catch { Add-Failure "2.5.10 GEO service synchronization: $($_.Exception.Message)" }
            try {
                Test-SshPrivateKeyInServiceMode -DnsPort $dnsPort -HttpPort $httpPort -ProfileDnsPort $profileDnsPort -RestoreProfileUid $uidA -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns
            } catch { Add-Failure "2.5.10 service SSH private-key use: $($_.Exception.Message)" }
        }

        if ($script:cdp.State -eq [Net.WebSockets.WebSocketState]::Open) {
            try {
                [void](Invoke-CvrCommand -Command 'patch_verge_config' -Payload @{ payload=@{ enable_tun_mode=$false } })
                Request-CvrGuiExit
            } catch { Add-Failure "Tauri runtime cleanup: $($_.Exception.Message)" }
        }
    }
} catch {
    if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) {
        $closureRole = if ($script:guiNativeJob) { $script:guiNativeJob.Role } else { 'fixture-server' }
        $null = Set-CvrNativeProcessTreeClosureFailure -ErrorValue $_ -Role $closureRole
        Add-Failure 'Native setup or GUI/CDP blocker: process-tree closure is unconfirmed.'
    } else {
        Add-Failure "Native setup or GUI/CDP blocker: $($_.Exception.Message)"
    }
} finally {
    if ($script:cdp) {
        try { if ($script:cdp.State -eq [Net.WebSockets.WebSocketState]::Open) { Close-CvrWebSocketWithDeadline -Socket $script:cdp -DeadlineUtc ([DateTime]::UtcNow.AddSeconds(3)) } }
        catch { Add-Failure "WebView2 cleanup: $($_.Exception.Message)" }
        $script:cdp.Dispose()
    }
    Invoke-CvrNativeTargetCleanup
    if ($gui) { try { $gui.Dispose() } catch { Add-Failure 'GUI process handle disposal failed.' } }
    if ($server) { try { $server.Dispose() } catch { Add-Failure 'Synthetic server process handle disposal failed.' } }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { Add-Failure 'Temporary CVR service remained after cleanup.' }
    foreach ($name in @('clash-verge','clash-verge-service','verge-mihomo','verge-mihomo-alpha')) { if (Get-Process -Name $name -ErrorAction SilentlyContinue) { Add-Failure "Temporary process remained: $name" } }
    try { Assert-SystemRoutesRemainScoped -OriginalDefaults $baselineDefaults -OriginalDns $baselineDns -Phase 'native cleanup' } catch { Add-Failure $_.Exception.Message }
}
$summary=@(
    '## Bounded native CVR 2.5.10 acceptance',
    '- Requires an actual GUI window and invokes the installed Tauri commands through its WebView2 page.',
    '- Checks ready service mode, SCM service, live core path and SHA against the fresh source build.',
    '- Runs generic synthetic DNS/HTTP fixtures, including a remote subscription DNS update that must clear the profile override and use the new resolver.',
    '- Verifies SSH private-key staging in service mode using authenticated loopback SSH and a synthetic HTTP target.',
    '- Verifies GEO sync handoff with random synthetic bytes before validation; it does not parse a valid GEO database or test geo rules.',
    '- Authenticates a generic SSH key-file profile through the service-owned core and loopback-only synthetic HTTP forwarding.',
    '- Checks service-to-app GEO sync with synthetic marker bytes before validation; it does not prove real GEO database parsing or rule matching.',
    '- Verifies explicit 198.18.0.0/16 TUN routing and profile A-to-B-to-A reload/recovery.',
    '- Compares system default routes and physical DNS before/after; removes only the exact temporary synthetic route.',
    '- No production profiles, external VPN, secrets, paid runners, Actions cache or artifacts.'
)
if ($failures.Count) { $summary += "- Result: FAIL ($($failures.Count) assertion(s))."; $summary += $failures | ForEach-Object { "- Failure: $_" } }
else { $summary += '- Result: PASS.' }
Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $summary
$script:nativePhaseWatch.Stop()
$phaseOutcome = if ($failures.Count) { 'failure' } else { 'success' }
$phaseExitCode = if ($failures.Count) { 1 } else { 0 }
Write-Host (New-CvrNativeDiagnosticLine -Phase $Phase -Event 'finish' -Stage 'phase' -ElapsedMs $script:nativePhaseWatch.ElapsedMilliseconds -Outcome $phaseOutcome -ExitCode $phaseExitCode -TimedOut ([bool]$script:nativeWaitTimedOut))
if ($script:nativeProcessTreeClosureUnconfirmed) {
    if ($script:nativeProcessTreeClosureFailure -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$script:nativeProcessTreeClosureFailure.TreeStopped) {
        throw $script:nativeProcessTreeClosureFailure
    }
    throw (New-CvrNativeProcessException -Role 'fixture-server' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false)
}
if ($failures.Count) { throw "Native Windows acceptance failed: $($failures -join ' | ')" }