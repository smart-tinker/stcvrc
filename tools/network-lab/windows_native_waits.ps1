function Get-CvrNativeWaitPhase {
    $phase = [string]$script:nativePhase
    if ($phase -in @('seed','exercise','recovery','candidate-exercise')) { return $phase }
    return 'candidate-exercise'
}

function New-CvrNativeDiagnosticLine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('seed','exercise','recovery','candidate-exercise')][string]$Phase,
        [Parameter(Mandatory)][ValidateSet('start','finish','timeout','checkpoint')][string]$Event,
        [ValidateSet('phase','websocket-connect','websocket-send','websocket-receive','websocket-close','process-cleanup')][string]$Stage = 'phase',
        [ValidateRange(0,2147483647)][long]$ElapsedMs = 0,
        [ValidateSet('running','success','failure','timeout','unknown')][string]$Outcome = 'unknown',
        [Nullable[int]]$ExitCode = $null,
        [Nullable[bool]]$TimedOut = $null
    )
    $freeMemoryMb = $null
    $processCount = $null
    if ($Stage -eq 'phase') {
        try {
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 2 -ErrorAction Stop
            if ($null -ne $os.FreePhysicalMemory) {
                $freeMemoryMb = [long][Math]::Floor([double]$os.FreePhysicalMemory / 1024)
            }
        } catch {}
        try { $processCount = [int]@(Get-Process -ErrorAction Stop).Count } catch {}
    }
    $record = [ordered]@{
        schema = 1
        phase = $Phase
        event = $Event
        stage = $Stage
        utc = [DateTime]::UtcNow.ToString('o',[Globalization.CultureInfo]::InvariantCulture)
        elapsedMs = [long]$ElapsedMs
        outcome = $Outcome
        exitCode = $ExitCode
        timedOut = $TimedOut
        freeMemoryMb = $freeMemoryMb
        processCount = $processCount
    }
    return ('STCVRC_DIAG ' + (ConvertTo-Json -InputObject $record -Compress -Depth 4))
}

function Invoke-CvrWebSocketOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.WebSocket]$Socket,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc,
        [Parameter(Mandatory)][ValidateSet('connect','send','receive','close')][string]$Operation,
        [Parameter(Mandatory)][scriptblock]$StartOperation
    )
    $stage = switch ($Operation) {
        'connect' { 'websocket-connect' }
        'send' { 'websocket-send' }
        'receive' { 'websocket-receive' }
        'close' { 'websocket-close' }
    }
    $phase = Get-CvrNativeWaitPhase
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'start' -Stage $stage -Outcome 'running')
    $source = [Threading.CancellationTokenSource]::new()
    $task = $null
    try {
        $remaining = [int][Math]::Ceiling(($DeadlineUtc - [DateTime]::UtcNow).TotalMilliseconds)
        if ($remaining -lt 1) {
            try { $Socket.Abort() } catch {}
            throw [TimeoutException]::new('WebSocket operation deadline expired.')
        }
        $task = & $StartOperation $source.Token
        if ($null -eq $task -or -not ($task -is [Threading.Tasks.Task])) {
            throw [InvalidOperationException]::new('WebSocket operation did not return a task.')
        }
        $completed = $false
        try { $completed = [bool]$task.Wait($remaining) }
        catch [AggregateException] { $completed = $true }
        if (-not $completed) {
            try { $source.Cancel() } catch {}
            try { $Socket.Abort() } catch {}
            try { $null = $task.Wait(1000) } catch {}
            throw [TimeoutException]::new('WebSocket operation exceeded its deadline.')
        }
        $result = $task.GetAwaiter().GetResult()
        $watch.Stop()
        Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'finish' -Stage $stage -ElapsedMs $watch.ElapsedMilliseconds -Outcome 'success' -TimedOut $false)
        if ($Operation -eq 'receive') { return $result }
    } catch {
        $exception = $_.Exception
        if ($exception -is [AggregateException]) { $exception = $exception.GetBaseException() }
        $timedOut = ($exception -is [TimeoutException]) -or ([DateTime]::UtcNow -ge $DeadlineUtc)
        if ($timedOut) {
            try { $source.Cancel() } catch {}
            try { $Socket.Abort() } catch {}
            $script:nativeWaitTimedOut = $true
        }
        $watch.Stop()
        $outcome = if ($timedOut) { 'timeout' } else { 'failure' }
        Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'finish' -Stage $stage -ElapsedMs $watch.ElapsedMilliseconds -Outcome $outcome -TimedOut ([bool]$timedOut))
        if ($timedOut -and $exception -isnot [TimeoutException]) {
            throw [TimeoutException]::new('WebSocket operation exceeded its deadline.',$exception)
        }
        throw $exception
    } finally {
        $source.Dispose()
    }
}

function Connect-CvrWebSocketWithDeadline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.ClientWebSocket]$Socket,
        [Parameter(Mandatory)][Uri]$Uri,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc
    )
    Invoke-CvrWebSocketOperation -Socket $Socket -DeadlineUtc $DeadlineUtc -Operation 'connect' -StartOperation {
        param($token)
        $Socket.ConnectAsync($Uri,$token)
    }
}

function Send-CvrWebSocketMessage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.WebSocket]$Socket,
        [Parameter(Mandatory)][byte[]]$Bytes,
        [Parameter(Mandatory)][Net.WebSockets.WebSocketMessageType]$MessageType,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc
    )
    Invoke-CvrWebSocketOperation -Socket $Socket -DeadlineUtc $DeadlineUtc -Operation 'send' -StartOperation {
        param($token)
        $Socket.SendAsync([ArraySegment[byte]]::new($Bytes),$MessageType,$true,$token)
    }
}

function Receive-CvrWebSocketMessage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.WebSocket]$Socket,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc,
        [ValidateRange(1024,1048576)][int]$BufferSize = 16384
    )
    $bytes = New-Object byte[] $BufferSize
    $receiveResult = Invoke-CvrWebSocketOperation -Socket $Socket -DeadlineUtc $DeadlineUtc -Operation 'receive' -StartOperation {
        param($token)
        $Socket.ReceiveAsync([ArraySegment[byte]]::new($bytes),$token)
    }
    return [PSCustomObject]@{
        Buffer = $bytes
        Count = [int]$receiveResult.Count
        EndOfMessage = [bool]$receiveResult.EndOfMessage
        MessageType = [Net.WebSockets.WebSocketMessageType]$receiveResult.MessageType
    }
}

function Receive-CvrWebSocketTextMessage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.WebSocket]$Socket,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc,
        [ValidateRange(1024,1048576)][int]$BufferSize = 16384
    )
    $stream = [IO.MemoryStream]::new()
    $messageType = $null
    try {
        do {
            $frame = Receive-CvrWebSocketMessage -Socket $Socket -DeadlineUtc $DeadlineUtc -BufferSize $BufferSize
            if ($frame.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) {
                throw 'WebSocket closed before the text message was complete.'
            }
            if ($frame.MessageType -ne [Net.WebSockets.WebSocketMessageType]::Text) {
                throw 'WebSocket returned a non-text frame for a CDP message.'
            }
            if ($frame.Buffer -isnot [byte[]] -or $frame.Count -lt 0 -or $frame.Count -gt $frame.Buffer.Length) {
                throw 'WebSocket returned invalid text frame data.'
            }
            if ($null -eq $messageType) {
                $messageType = $frame.MessageType
            } elseif ($frame.MessageType -ne $messageType) {
                throw 'WebSocket changed message type during a fragmented message.'
            }
            $stream.Write($frame.Buffer, 0, $frame.Count)
        } while (-not $frame.EndOfMessage)
        $utf8 = [Text.UTF8Encoding]::new($false, $true)
        return $utf8.GetString($stream.ToArray())
    } finally {
        $stream.Dispose()
    }
}

function Receive-CvrWebSocketJsonMessage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.WebSocket]$Socket,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc,
        [ValidateRange(1024,1048576)][int]$BufferSize = 16384
    )
    $messageText = Receive-CvrWebSocketTextMessage -Socket $Socket -DeadlineUtc $DeadlineUtc -BufferSize $BufferSize
    return (ConvertFrom-Json -InputObject $messageText -ErrorAction Stop)
}

function Invoke-CvrCdpRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.WebSocket]$Socket,
        [Parameter(Mandatory)][byte[]]$PacketBytes,
        [Parameter(Mandatory)][long]$ExpectedId,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc,
        [ValidateRange(1024,1048576)][int]$BufferSize = 16384
    )
    Send-CvrWebSocketMessage -Socket $Socket -Bytes $PacketBytes -MessageType ([Net.WebSockets.WebSocketMessageType]::Text) -DeadlineUtc $DeadlineUtc
    while ($true) {
        if ([DateTime]::UtcNow -ge $DeadlineUtc) {
            $script:nativeWaitTimedOut = $true
            try { $Socket.Abort() } catch {}
            throw [TimeoutException]::new('CDP request response exceeded its absolute deadline.')
        }
        $reply = Receive-CvrWebSocketJsonMessage -Socket $Socket -DeadlineUtc $DeadlineUtc -BufferSize $BufferSize
        if ([DateTime]::UtcNow -ge $DeadlineUtc) {
            $script:nativeWaitTimedOut = $true
            try { $Socket.Abort() } catch {}
            throw [TimeoutException]::new('CDP request response exceeded its absolute deadline.')
        }
        if ($reply.id -eq $ExpectedId) { return $reply }
    }
}

function Close-CvrWebSocketWithDeadline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Net.WebSockets.WebSocket]$Socket,
        [Parameter(Mandatory)][DateTime]$DeadlineUtc
    )
    Invoke-CvrWebSocketOperation -Socket $Socket -DeadlineUtc $DeadlineUtc -Operation 'close' -StartOperation {
        param($token)
        $Socket.CloseAsync([Net.WebSockets.WebSocketCloseStatus]::NormalClosure,'complete',$token)
    }
}

function ConvertTo-CvrNativeProcessCreationFileTimeUtc {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$CreationDate)

    try {
        if ($CreationDate -is [DateTime]) {
            $createdUtc = ([DateTime]$CreationDate).ToUniversalTime()
        } elseif ($CreationDate -is [string] -and -not [string]::IsNullOrWhiteSpace([string]$CreationDate)) {
            $createdUtc = [Management.ManagementDateTimeConverter]::ToDateTime([string]$CreationDate).ToUniversalTime()
        } else {
            throw [InvalidDataException]::new('process-creation-date-invalid')
        }
        $fileTimeUtc = [long]$createdUtc.ToFileTimeUtc()
        if ($fileTimeUtc -le 0) { throw [InvalidDataException]::new('process-creation-date-invalid') }
        return $fileTimeUtc
    } catch {
        throw [InvalidDataException]::new('process-creation-date-invalid')
    }
}

function Wait-CvrProcessWithDeadline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Diagnostics.Process]$Process,
        [ValidateRange(1,600000)][int]$TimeoutMilliseconds,
        [ValidateRange(100,30000)][int]$CleanupWaitMilliseconds = 5000
    )
    $phase = Get-CvrNativeWaitPhase
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'start' -Stage 'process-cleanup' -Outcome 'running')
    $processId = [int]$Process.Id
    $timedOut = $false
    $taskkillReportedSuccess = $false
    $rootExited = $false
    try {
        $Process.Refresh()
        if (-not $Process.HasExited) {
            $timedOut = -not [bool]$Process.WaitForExit($TimeoutMilliseconds)
        }
        if ($timedOut) {
            $cleanupWatch = [Diagnostics.Stopwatch]::StartNew()
            $killer = $null
            try {
                $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
                $killer = Start-Process -FilePath $taskkill -ArgumentList @('/PID',[string]$processId,'/T','/F') -PassThru -WindowStyle Hidden
                $killerCompleted = [bool]$killer.WaitForExit($CleanupWaitMilliseconds)
                if ($killerCompleted) {
                    $taskkillReportedSuccess = ([int]$killer.ExitCode -eq 0)
                } else {
                    try { $killer.Kill() } catch {}
                    try { $null = $killer.WaitForExit(250) } catch {}
                }
            } catch {
                $taskkillReportedSuccess = $false
            } finally {
                if ($killer) { $killer.Dispose() }
            }
            $Process.Refresh()
            if (-not $Process.HasExited) {
                $remaining = [int][Math]::Max(0,$CleanupWaitMilliseconds - [int]$cleanupWatch.ElapsedMilliseconds)
                if ($remaining -gt 0) { try { $null = $Process.WaitForExit($remaining) } catch {} }
            }
            $Process.Refresh()
            if (-not $Process.HasExited) {
                try { $Process.Kill() } catch {}
                $remaining = [int][Math]::Max(0,$CleanupWaitMilliseconds - [int]$cleanupWatch.ElapsedMilliseconds)
                if ($remaining -gt 0) { try { $null = $Process.WaitForExit($remaining) } catch {} }
                $Process.Refresh()
            }
        }
        $Process.Refresh()
        $rootExited = [bool]$Process.HasExited
        $exitCode = if ($rootExited) { [Nullable[int]]$Process.ExitCode } else { $null }
        $watch.Stop()
        $outcome = if ($rootExited -and (-not $timedOut -or $taskkillReportedSuccess)) { 'success' } else { 'failure' }
        Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'finish' -Stage 'process-cleanup' -ElapsedMs $watch.ElapsedMilliseconds -Outcome $outcome -ExitCode $exitCode -TimedOut ([bool]$timedOut))
        Write-Host ("STCVRC_PROCESS_CLEANUP phase=$phase rootExited=$rootExited childStopped=False treeKillSucceeded=False taskkillReportedSuccess=$taskkillReportedSuccess treeClosure=unconfirmed")
        return [pscustomobject]@{
            processId = $processId
            timedOut = [bool]$timedOut
            rootExited = [bool]$rootExited
            childStopped = $false
            treeKillSucceeded = $false
            taskkillReportedSuccess = [bool]$taskkillReportedSuccess
            treeClosure = 'unconfirmed'
            exitCode = $exitCode
            elapsedMs = [long]$watch.ElapsedMilliseconds
        }
    } catch {
        try { $Process.Refresh(); $rootExited = [bool]$Process.HasExited } catch {}
        $watch.Stop()
        Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'finish' -Stage 'process-cleanup' -ElapsedMs $watch.ElapsedMilliseconds -Outcome 'failure' -TimedOut ([bool]$timedOut))
        Write-Host ("STCVRC_PROCESS_CLEANUP phase=$phase rootExited=$rootExited childStopped=False treeKillSucceeded=False taskkillReportedSuccess=$taskkillReportedSuccess treeClosure=unconfirmed")
        throw
    }
}

function Initialize-CvrNativeProcessContainment {
    if (-not ('Stcvrc.CvrJobProcess' -as [type])) {
        Add-Type -TypeDefinition @'
namespace Stcvrc
{
    public sealed class CvrJobStartException : System.Exception
    {
        public string Stage { get; private set; }
        public bool StopUnconfirmed { get; private set; }
        public CvrJobStartException(string stage, bool stopUnconfirmed) : base("CVR process start failed at " + stage + ".")
        {
            Stage = stage;
            StopUnconfirmed = stopUnconfirmed;
        }
    }

    public sealed class CvrJobWaitResult
    {
        public bool TimedOut { get; internal set; }
        public bool TreeStopped { get; internal set; }
        public bool RootExited { get; internal set; }
        public bool HasExitCode { get; internal set; }
        public int ExitCode { get; internal set; }
        public uint ActiveProcesses { get; internal set; }
        public string FailureReason { get; internal set; }
        public System.DateTime StartedUtc { get; internal set; }
        public System.DateTime FinishedUtc { get; internal set; }
        public System.DateTime RootExitUtc { get; internal set; }
    }

    public sealed class CvrJobProcessIdSnapshot
    {
        public bool Complete { get; internal set; }
        public bool Stable { get; internal set; }
        public bool RootExited { get; internal set; }
        public uint RootProcessId { get; internal set; }
        public uint ActiveBefore { get; internal set; }
        public uint ActiveAfter { get; internal set; }
        public uint AssignedCount { get; internal set; }
        public uint ListCount { get; internal set; }
        public uint RootOccurrences { get; internal set; }
        public uint[] ProcessIds { get; internal set; }
        public string FailureReason { get; internal set; }
    }

    public sealed class CvrNativeProcessException : System.Exception
    {
        public string Role { get; private set; }
        public string Reason { get; private set; }
        public bool TreeStopped { get; private set; }
        public bool TimedOut { get; private set; }
        public bool HasExitCode { get; private set; }
        public int ExitCode { get; private set; }
        public long ElapsedMilliseconds { get; private set; }
        public CvrNativeProcessException(string role, string reason, bool treeStopped, bool timedOut, bool hasExitCode, int exitCode, long elapsedMilliseconds)
            : base("Native process " + role + " ended with " + reason + ".")
        {
            Role = role; Reason = reason; TreeStopped = treeStopped; TimedOut = timedOut;
            HasExitCode = hasExitCode; ExitCode = exitCode; ElapsedMilliseconds = elapsedMilliseconds;
        }
    }

    public sealed class CvrExistingProcessStopResult
    {
        public string Outcome { get; internal set; }
        public int ErrorCode { get; internal set; }
    }

    public sealed class CvrJobProcess : System.IDisposable
    {
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint DETACHED_PROCESS = 0x00000008;
        private const uint STARTF_USESHOWWINDOW = 0x00000001;
        private const ushort SW_SHOWNORMAL = 1;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const uint WAIT_OBJECT_0 = 0;
        private const uint TERMINATION_CODE = 0xE0000001;
        private const int JobObjectBasicAccountingInformation = 1;
        private const int JobObjectBasicProcessIdList = 3;
        private const int JobObjectExtendedLimitInformation = 9;
        private const int ErrorMoreData = 234;
        private const int MaximumProcessIdSnapshotCount = 8;
        private System.IntPtr _job;
        private System.IntPtr _process;
        private System.IntPtr _thread;
        private readonly int _processId;
        private readonly System.DateTime _startedUtc;
        private bool _disposed;
        private bool _treeStopped;
        private const uint PROCESS_TERMINATE = 0x0001;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint SYNCHRONIZE = 0x00100000;

        private CvrJobProcess(System.IntPtr job, System.IntPtr process, System.IntPtr thread, int processId, System.DateTime startedUtc)
        {
            _job = job; _process = process; _thread = thread; _processId = processId;
            _startedUtc = startedUtc;
        }

        public int RootProcessId { get { return _processId; } }
        public System.DateTime StartedUtc { get { return _startedUtc; } }
        public bool RootHasExited { get { return RootIsSignaled(); } }
        public uint ActiveProcessCount { get { uint active; return TryGetActiveCount(out active) ? active : System.UInt32.MaxValue; } }
        public bool TreeStopped { get { uint active; return _treeStopped && RootIsSignaled() && TryGetActiveCount(out active) && active == 0; } }
        public System.DateTime RootExitUtc
        {
            get { System.DateTime? value = ReadProcessTime(_process, true); return value.HasValue ? value.Value : System.DateTime.MinValue; }
        }

        public static CvrJobProcess Start(string executablePath, string[] arguments, string workingDirectory, int cleanupTimeoutMilliseconds, bool visibleWindow = false, bool detachedConsole = false)
        {
            if (visibleWindow && detachedConsole) throw new System.ArgumentException("A visible window cannot be detached.");
            if (cleanupTimeoutMilliseconds < 1 || cleanupTimeoutMilliseconds > 30000) throw new System.ArgumentOutOfRangeException("cleanupTimeoutMilliseconds");
            if (System.String.IsNullOrWhiteSpace(executablePath) || !System.IO.Path.IsPathRooted(executablePath))
                throw new System.ArgumentException("An absolute executable path is required.");
            string fullPath = System.IO.Path.GetFullPath(executablePath);
            if (System.String.IsNullOrWhiteSpace(workingDirectory))
                throw new System.ArgumentException("A working directory is required.");
            string fullWorkingDirectory = System.IO.Path.GetFullPath(workingDirectory);
            System.IntPtr job = CreateJobObjectW(System.IntPtr.Zero, null);
            if (job == System.IntPtr.Zero) throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
            try
            {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                int size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                System.IntPtr memory = System.Runtime.InteropServices.Marshal.AllocHGlobal(size);
                try
                {
                    System.Runtime.InteropServices.Marshal.StructureToPtr(limits, memory, false);
                    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, memory, (uint)size))
                        throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                }
                finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(memory); }

                string commandLine = QuoteArgument(fullPath);
                if (arguments != null) foreach (string argument in arguments) commandLine += " " + QuoteArgument(argument ?? System.String.Empty);
                System.Text.StringBuilder mutableCommandLine = new System.Text.StringBuilder(commandLine);
                STARTUPINFO startup = new STARTUPINFO();
                startup.cb = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(STARTUPINFO));
                uint creationFlags = CREATE_SUSPENDED;
                if (visibleWindow)
                {
                    startup.dwFlags = STARTF_USESHOWWINDOW;
                    startup.wShowWindow = SW_SHOWNORMAL;
                }
                else creationFlags |= detachedConsole ? DETACHED_PROCESS : CREATE_NO_WINDOW;
                PROCESS_INFORMATION info;
                if (!CreateProcessW(fullPath, mutableCommandLine, System.IntPtr.Zero, System.IntPtr.Zero, false,
                    creationFlags, System.IntPtr.Zero, fullWorkingDirectory, ref startup, out info))
                    throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());

                System.DateTime? startedUtc = ReadProcessTime(info.hProcess, false);
                if (!startedUtc.HasValue)
                {
                    bool stopped = TerminateSuspendedRoot(info.hProcess, cleanupTimeoutMilliseconds);
                    CloseHandle(info.hThread); CloseHandle(info.hProcess); CloseHandle(job); job = System.IntPtr.Zero;
                    throw new CvrJobStartException("process-identity", !stopped);
                }

                if (!AssignProcessToJobObject(job, info.hProcess))
                {
                    bool stopped = TerminateSuspendedRoot(info.hProcess, cleanupTimeoutMilliseconds);
                    CloseHandle(info.hThread); CloseHandle(info.hProcess); CloseHandle(job); job = System.IntPtr.Zero;
                    throw new CvrJobStartException("job-assignment", !stopped);
                }
                uint priorSuspendCount = ResumeThread(info.hThread);
                if (priorSuspendCount != 1)
                {
                    bool stopped = TerminateAssignedJob(job, info.hProcess, cleanupTimeoutMilliseconds);
                    CloseHandle(info.hThread); CloseHandle(info.hProcess); CloseHandle(job); job = System.IntPtr.Zero;
                    throw new CvrJobStartException("thread-resume", !stopped);
                }
                return new CvrJobProcess(job, info.hProcess, info.hThread, unchecked((int)info.dwProcessId), startedUtc.Value);
            }
            catch
            {
                if (job != System.IntPtr.Zero) CloseHandle(job);
                throw;
            }
        }

        public CvrJobProcessIdSnapshot GetProcessIdSnapshot()
        {
            if (_disposed) throw new System.ObjectDisposedException("CvrJobProcess");
            CvrJobProcessIdSnapshot result = new CvrJobProcessIdSnapshot();
            result.RootProcessId = unchecked((uint)_processId); result.ProcessIds = new uint[0]; result.FailureReason = "unknown";
            uint activeBefore;
            if (!TryGetActiveCount(out activeBefore)) { result.FailureReason = "job-query"; return result; }
            result.ActiveBefore = activeBefore;
            if (RootIsSignaled()) { result.RootExited = true; result.FailureReason = "root-exited"; return result; }
            uint assignedFirst, listedFirst, assignedSecond, listedSecond; uint[] idsFirst, idsSecond; string queryFailure;
            if (!TryQueryProcessIds(_job, out assignedFirst, out listedFirst, out idsFirst, out queryFailure)) { result.FailureReason = queryFailure; return result; }
            if (!TryQueryProcessIds(_job, out assignedSecond, out listedSecond, out idsSecond, out queryFailure)) { result.FailureReason = queryFailure; return result; }
            uint activeAfter;
            if (!TryGetActiveCount(out activeAfter)) { result.FailureReason = "job-query"; return result; }
            result.ActiveAfter = activeAfter; result.AssignedCount = assignedSecond; result.ListCount = listedSecond; result.ProcessIds = idsSecond;
            for (int i = 0; i < idsSecond.Length; i++) if (idsSecond[i] == result.RootProcessId) result.RootOccurrences++;
            result.RootExited = RootIsSignaled();
            if (result.RootExited) { result.FailureReason = "root-exited"; return result; }
            bool sameIds = idsFirst.Length == idsSecond.Length;
            if (sameIds) for (int i = 0; i < idsFirst.Length && sameIds; i++)
            {
                bool found = false;
                for (int j = 0; j < idsSecond.Length; j++) if (idsFirst[i] == idsSecond[j]) { found = true; break; }
                if (!found) sameIds = false;
            }
            if (assignedFirst != assignedSecond || listedFirst != listedSecond || !sameIds || activeBefore != activeAfter) { result.FailureReason = "race"; return result; }
            if (assignedSecond != listedSecond || assignedSecond != activeBefore || assignedSecond != activeAfter) { result.FailureReason = "incomplete"; return result; }
            if (result.RootOccurrences != 1) { result.FailureReason = "root-missing"; return result; }
            result.Complete = true; result.Stable = true; result.FailureReason = "none"; return result;
        }

        public CvrJobWaitResult GetSnapshot()
        {
            if (_disposed) throw new System.ObjectDisposedException("CvrJobProcess");
            uint active;
            bool queried = TryGetActiveCount(out active);
            string failure = queried ? "none" : "job-query";
            bool rootExited = RootIsSignaled();
            bool stopped = queried && rootExited && active == 0;
            if (stopped) _treeStopped = true;
            return MakeResult(false, stopped, failure, active);
        }

        public CvrJobWaitResult WaitForTree(int timeoutMilliseconds, int cleanupTimeoutMilliseconds)
        {
            if (_disposed) throw new System.ObjectDisposedException("CvrJobProcess");
            if (timeoutMilliseconds < 1 || timeoutMilliseconds > 120000) throw new System.ArgumentOutOfRangeException("timeoutMilliseconds");
            if (cleanupTimeoutMilliseconds < 1 || cleanupTimeoutMilliseconds > 30000) throw new System.ArgumentOutOfRangeException("cleanupTimeoutMilliseconds");
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                uint active;
                if (!TryGetActiveCount(out active)) return TerminateAndWaitCore(false, "job-query", cleanupTimeoutMilliseconds);
                if (RootIsSignaled() && active == 0)
                {
                    _treeStopped = true;
                    return MakeResult(false, true, "none", active);
                }
                int remaining = timeoutMilliseconds - unchecked((int)watch.ElapsedMilliseconds);
                System.Threading.Thread.Sleep(System.Math.Max(1, System.Math.Min(50, remaining)));
            }
            return TerminateAndWaitCore(true, "operation-timeout", cleanupTimeoutMilliseconds);
        }

        public CvrJobWaitResult TerminateAndWait(int cleanupTimeoutMilliseconds)
        {
            if (_disposed) throw new System.ObjectDisposedException("CvrJobProcess");
            if (cleanupTimeoutMilliseconds < 1 || cleanupTimeoutMilliseconds > 30000) throw new System.ArgumentOutOfRangeException("cleanupTimeoutMilliseconds");
            return TerminateAndWaitCore(false, "none", cleanupTimeoutMilliseconds);
        }

        private CvrJobWaitResult TerminateAndWaitCore(bool timedOut, string priorFailure, int cleanupTimeoutMilliseconds)
        {
            string failure = priorFailure;
            if ((_job == System.IntPtr.Zero || !TerminateJobObject(_job, TERMINATION_CODE)) && failure == "none")
                failure = "job-termination";
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < cleanupTimeoutMilliseconds)
            {
                uint active;
                if (TryGetActiveCount(out active) && RootIsSignaled() && active == 0)
                {
                    _treeStopped = true;
                    return MakeResult(timedOut, true, failure, active);
                }
                int remaining = cleanupTimeoutMilliseconds - unchecked((int)watch.ElapsedMilliseconds);
                System.Threading.Thread.Sleep(System.Math.Max(1, System.Math.Min(50, remaining)));
            }
            uint finalActive;
            if (TryGetActiveCount(out finalActive) && RootIsSignaled() && finalActive == 0)
            {
                _treeStopped = true;
                return MakeResult(timedOut, true, failure, finalActive);
            }
            if (failure == "none") failure = "tree-stop-unconfirmed";
            if (!TryGetActiveCount(out finalActive)) finalActive = System.UInt32.MaxValue;
            return MakeResult(timedOut, false, failure, finalActive);
        }

        private CvrJobWaitResult MakeResult(bool timedOut, bool stopped, string failure, uint active)
        {
            CvrJobWaitResult result = new CvrJobWaitResult();
            result.TimedOut = timedOut; result.TreeStopped = stopped; result.RootExited = RootIsSignaled();
            result.ActiveProcesses = active; result.FailureReason = failure;
            result.StartedUtc = _startedUtc; result.FinishedUtc = System.DateTime.UtcNow;
            System.DateTime? exitTime = ReadProcessTime(_process, true);
            result.RootExitUtc = exitTime.HasValue ? exitTime.Value : System.DateTime.MinValue;
            uint code;
            if (result.RootExited && GetExitCodeProcess(_process, out code))
            {
                result.HasExitCode = true; result.ExitCode = unchecked((int)code);
            }
            return result;
        }

        public static CvrExistingProcessStopResult RequestTerminateExisting(int processId, long expectedCreationFileTimeUtc, string expectedImagePath)
        {
            CvrExistingProcessStopResult result = new CvrExistingProcessStopResult();
            result.Outcome = "unavailable";
            result.ErrorCode = 0;
            if (processId <= 0 || expectedCreationFileTimeUtc <= 0 || System.String.IsNullOrWhiteSpace(expectedImagePath))
            {
                result.Outcome = "identity-mismatch";
                return result;
            }
            System.IntPtr process = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, unchecked((uint)processId));
            if (process == System.IntPtr.Zero)
            {
                result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                result.Outcome = result.ErrorCode == 87 ? "not-found" : "unavailable";
                return result;
            }
            try
            {
                FILETIME created, exited, kernel, user;
                if (!GetProcessTimes(process, out created, out exited, out kernel, out user))
                {
                    result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    return result;
                }
                long creationTicks = ((long)created.dwHighDateTime << 32) | created.dwLowDateTime;
                long creationDifference = creationTicks - expectedCreationFileTimeUtc;
                if (creationDifference < 0) creationDifference = -creationDifference;
                // Win32_Process CreationDate is exposed at microsecond precision; tolerate only its sub-microsecond conversion loss.
                if (creationDifference > 10)
                {
                    result.Outcome = "identity-mismatch";
                    return result;
                }
                System.Text.StringBuilder imagePath = new System.Text.StringBuilder(32768);
                uint imagePathLength = (uint)imagePath.Capacity;
                if (!QueryFullProcessImageNameW(process, 0, imagePath, ref imagePathLength))
                {
                    result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    return result;
                }
                string actual = NormalizeImagePath(imagePath.ToString());
                string expected = NormalizeImagePath(expectedImagePath);
                if (!System.String.Equals(actual, expected, System.StringComparison.OrdinalIgnoreCase))
                {
                    result.Outcome = "identity-mismatch";
                    return result;
                }
                if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0)
                {
                    result.Outcome = "already-exited";
                    return result;
                }
                if (!TerminateProcess(process, TERMINATION_CODE))
                {
                    result.ErrorCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0)
                    {
                        result.Outcome = "already-exited";
                        return result;
                    }
                    return result;
                }
                result.Outcome = "request-sent";
                return result;
            }
            finally { CloseHandle(process); }
        }

        private static string NormalizeImagePath(string path)
        {
            if (System.String.IsNullOrWhiteSpace(path)) return System.String.Empty;
            if (path.StartsWith(@"\\?\", System.StringComparison.Ordinal)) path = path.Substring(4);
            return System.IO.Path.GetFullPath(path).TrimEnd(System.IO.Path.DirectorySeparatorChar);
        }

        private bool RootIsSignaled()
        {
            return _process != System.IntPtr.Zero && WaitForSingleObject(_process, 0) == WAIT_OBJECT_0;
        }

        private bool TryGetActiveCount(out uint active)
        {
            active = System.UInt32.MaxValue;
            if (_job == System.IntPtr.Zero) return false;
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
            uint returned;
            int size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            if (!QueryInformationJobObject(_job, JobObjectBasicAccountingInformation, out info, (uint)size, out returned)) return false;
            active = info.ActiveProcesses;
            return true;
        }

        private static bool TerminateSuspendedRoot(System.IntPtr process, int cleanupTimeoutMilliseconds)
        {
            TerminateProcess(process, TERMINATION_CODE);
            return WaitForSingleObject(process, unchecked((uint)cleanupTimeoutMilliseconds)) == WAIT_OBJECT_0;
        }

        private static bool TerminateAssignedJob(System.IntPtr job, System.IntPtr process, int cleanupTimeoutMilliseconds)
        {
            TerminateJobObject(job, TERMINATION_CODE);
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < cleanupTimeoutMilliseconds)
            {
                uint active;
                if (QueryActiveCount(job, out active) && WaitForSingleObject(process, 0) == WAIT_OBJECT_0 && active == 0) return true;
                int remaining = cleanupTimeoutMilliseconds - unchecked((int)watch.ElapsedMilliseconds);
                System.Threading.Thread.Sleep(System.Math.Max(1, System.Math.Min(50, remaining)));
            }
            uint finalActive;
            return QueryActiveCount(job, out finalActive) && WaitForSingleObject(process, 0) == WAIT_OBJECT_0 && finalActive == 0;
        }

        private static bool TryQueryProcessIds(System.IntPtr job, out uint assigned, out uint listed, out uint[] processIds, out string failureReason)
        {
            assigned=0;listed=0;processIds=new uint[0];failureReason="unknown";
            if(job==System.IntPtr.Zero){failureReason="job-query";return false;}
            int size=8+MaximumProcessIdSnapshotCount*System.IntPtr.Size;System.IntPtr buffer=System.Runtime.InteropServices.Marshal.AllocHGlobal(size);
            try{
                for(int offset=0;offset<size;offset+=4)System.Runtime.InteropServices.Marshal.WriteInt32(buffer,offset,0);
                uint returned;
                if(!QueryInformationJobObject(job,JobObjectBasicProcessIdList,buffer,(uint)size,out returned)){failureReason=System.Runtime.InteropServices.Marshal.GetLastWin32Error()==ErrorMoreData?"incomplete":"job-query";return false;}
                assigned=unchecked((uint)System.Runtime.InteropServices.Marshal.ReadInt32(buffer,0));listed=unchecked((uint)System.Runtime.InteropServices.Marshal.ReadInt32(buffer,4));
                if(assigned>MaximumProcessIdSnapshotCount||listed>MaximumProcessIdSnapshotCount||assigned!=listed||returned<(uint)(8+((int)listed*System.IntPtr.Size))){failureReason="incomplete";return false;}
                uint[] values=new uint[(int)listed];
                for(int i=0;i<values.Length;i++){
                    int offset=8+i*System.IntPtr.Size;
                    ulong pid=System.IntPtr.Size==4?(ulong)unchecked((uint)System.Runtime.InteropServices.Marshal.ReadInt32(buffer,offset)):unchecked((ulong)System.Runtime.InteropServices.Marshal.ReadInt64(buffer,offset));
                    if(pid==0||pid>System.UInt32.MaxValue){failureReason="invalid";return false;}values[i]=(uint)pid;
                    for(int j=0;j<i;j++)if(values[j]==values[i]){failureReason="invalid";return false;}
                }
                processIds=values;failureReason="none";return true;
            }finally{System.Runtime.InteropServices.Marshal.FreeHGlobal(buffer);}
        }

        private static bool QueryActiveCount(System.IntPtr job, out uint active)
        {
            active = System.UInt32.MaxValue;
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
            uint returned;
            int size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, out info, (uint)size, out returned)) return false;
            active = info.ActiveProcesses;
            return true;
        }

        private static System.DateTime? ReadProcessTime(System.IntPtr process, bool exitTime)
        {
            if (process == System.IntPtr.Zero) return null;
            FILETIME created, exited, kernel, user;
            if (!GetProcessTimes(process, out created, out exited, out kernel, out user)) return null;
            FILETIME value = exitTime ? exited : created;
            long ticks = ((long)value.dwHighDateTime << 32) | value.dwLowDateTime;
            if (ticks <= 0) return null;
            try { return System.DateTime.FromFileTimeUtc(ticks); } catch { return null; }
        }

        private static string QuoteArgument(string argument)
        {
            if (argument.Length > 0 && argument.IndexOfAny(new char[] { ' ', '\t', '\n', '\v', '"' }) < 0) return argument;
            System.Text.StringBuilder quoted = new System.Text.StringBuilder();
            quoted.Append('"');
            int slashes = 0;
            foreach (char ch in argument)
            {
                if (ch == '\\') { slashes++; continue; }
                if (ch == '"') { quoted.Append('\\', slashes * 2 + 1); quoted.Append('"'); slashes = 0; continue; }
                if (slashes > 0) { quoted.Append('\\', slashes); slashes = 0; }
                quoted.Append(ch);
            }
            if (slashes > 0) quoted.Append('\\', slashes * 2);
            quoted.Append('"');
            return quoted.ToString();
        }

        public void Dispose()
        {
            if (_disposed) return;
            if (!_treeStopped && _job != System.IntPtr.Zero) TerminateJobObject(_job, TERMINATION_CODE);
            _disposed = true;
            if (_thread != System.IntPtr.Zero) { CloseHandle(_thread); _thread = System.IntPtr.Zero; }
            if (_process != System.IntPtr.Zero) { CloseHandle(_process); _process = System.IntPtr.Zero; }
            if (_job != System.IntPtr.Zero) { CloseHandle(_job); _job = System.IntPtr.Zero; }
        }

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public uint cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public ushort wShowWindow, cbReserved2;
            public System.IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION { public System.IntPtr hProcess, hThread; public uint dwProcessId, dwThreadId; }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct FILETIME { public uint dwLowDateTime, dwHighDateTime; }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public System.UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public System.UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct IO_COUNTERS { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public System.UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
        {
            public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
            public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
        }
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern System.IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "QueryFullProcessImageNameW")]
        private static extern bool QueryFullProcessImageNameW(System.IntPtr process, uint flags, System.Text.StringBuilder imageFileName, ref uint size);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "CreateJobObjectW")]
        private static extern System.IntPtr CreateJobObjectW(System.IntPtr attributes, string name);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(System.IntPtr job, int infoClass, System.IntPtr info, uint length);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(System.IntPtr job, int infoClass, out JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info, uint length, out uint returned);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(System.IntPtr job, int infoClass, System.IntPtr info, uint length, out uint returned);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(System.IntPtr job, System.IntPtr process);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(System.IntPtr thread);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(System.IntPtr job, uint exitCode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(System.IntPtr process, uint exitCode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(System.IntPtr handle, uint milliseconds);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(System.IntPtr process, out uint exitCode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(System.IntPtr process, out FILETIME creation, out FILETIME exit, out FILETIME kernel, out FILETIME user);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(System.IntPtr handle);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "CreateProcessW")]
        private static extern bool CreateProcessW(string app, System.Text.StringBuilder commandLine, System.IntPtr processAttributes, System.IntPtr threadAttributes, bool inheritHandles, uint flags, System.IntPtr environment, string currentDirectory, ref STARTUPINFO startup, out PROCESS_INFORMATION processInformation);
    }
}
'@
    }
}
Initialize-CvrNativeProcessContainment

function New-CvrNativeProcessException {
    param(
        [Parameter(Mandatory)][ValidateSet('installer-2.5.8','installer-2.5.10','helper-2.5.8','helper-2.5.10','gui-2.5.8','gui-2.5.10','fixture-server','sc-stop','sc-delete','fixture-helper')][string]$Role,
        [Parameter(Mandatory)][ValidateSet('identity-mismatch','launch-failed','operation-timeout','process-exit','job-query','tree-stop-unconfirmed','runner-stop-unconfirmed','deadline-expired','job-termination')][string]$Reason,
        [Parameter(Mandatory)][bool]$TreeStopped,
        [Parameter(Mandatory)][bool]$TimedOut,
        [Nullable[int]]$ExitCode = $null,
        [long]$ElapsedMilliseconds = 0
    )
    $hasExitCode = $null -ne $ExitCode
    $code = if ($hasExitCode) { [int]$ExitCode } else { 0 }
    return [Stcvrc.CvrNativeProcessException]::new($Role,$Reason,$TreeStopped,$TimedOut,$hasExitCode,$code,[long]$ElapsedMilliseconds)
}

function Test-CvrNativeJobStopUnconfirmed {
    param([Parameter(Mandatory)][object]$ErrorValue)
    $exception = if ($ErrorValue -is [System.Management.Automation.ErrorRecord]) { $ErrorValue.Exception } else { $ErrorValue }
    return ($exception -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$exception.TreeStopped)
}

function Test-CvrNativeTerminationRequest {
    param([Parameter(Mandatory)][object]$Result)
    $outcome = [string]$Result.Outcome
    if ($outcome -cin @('request-sent','already-exited','not-found')) { return $true }
    if ($outcome -cnotin @('identity-mismatch','unavailable')) { $outcome = 'other' }
    $errorCode = [string]$Result.ErrorCode
    if ($errorCode -cnotin @('0','5','6','32','87','123','299','1168','1314')) { $errorCode = 'other' }
    Write-Host "STCVRC_NATIVE_TERMINATION outcome=$outcome errorCode=$errorCode"
    return $false
}

function Get-CvrNativeRemainingMilliseconds {
    param(
        [Diagnostics.Stopwatch]$DeadlineWatch,
        [ValidateRange(1,600000)][int]$DeadlineMilliseconds,
        [ValidateRange(1,120000)][int]$PolicyMilliseconds
    )
    $remaining = [int][Math]::Floor($DeadlineMilliseconds - $DeadlineWatch.Elapsed.TotalMilliseconds)
    return [int][Math]::Min($PolicyMilliseconds,$remaining)
}

function Start-CvrNativeJobProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('installer-2.5.8','installer-2.5.10','helper-2.5.8','helper-2.5.10','gui-2.5.8','gui-2.5.10','fixture-server','sc-stop','sc-delete','fixture-helper')][string]$Role,
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$ArgumentList,
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [string]$ExpectedSha256,
        [Parameter(Mandatory)][Diagnostics.Stopwatch]$DeadlineWatch,
        [Parameter(Mandatory)][ValidateRange(1,600000)][int]$DeadlineMilliseconds,
        [Parameter(Mandatory)][ValidateRange(100,30000)][int]$CleanupTimeoutMilliseconds = 10000,
        [switch]$VisibleWindow,
        [switch]$DetachedConsole
    )
    if ($DetachedConsole -and ($VisibleWindow -or $Role -notin @('fixture-server','fixture-helper'))) { throw 'Detached console is restricted to hidden fixture processes.' }
    $remaining = Get-CvrNativeRemainingMilliseconds -DeadlineWatch $DeadlineWatch -DeadlineMilliseconds $DeadlineMilliseconds -PolicyMilliseconds 120000
    if ($remaining -lt 1) {
        throw (New-CvrNativeProcessException -Role $Role -Reason 'deadline-expired' -TreeStopped $true -TimedOut $true -ElapsedMilliseconds $DeadlineWatch.ElapsedMilliseconds)
    }
    $fullPath = [IO.Path]::GetFullPath($FilePath)
    $fullWorkingDirectory = [IO.Path]::GetFullPath($WorkingDirectory)
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf) -or -not (Test-Path -LiteralPath $fullWorkingDirectory -PathType Container)) {
        throw (New-CvrNativeProcessException -Role $Role -Reason 'identity-mismatch' -TreeStopped $true -TimedOut $false -ElapsedMilliseconds $DeadlineWatch.ElapsedMilliseconds)
    }
    if ($Role -in @('sc-stop','sc-delete')) {
        $expectedSystemPath = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\sc.exe'))
        $systemItem = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
        if (-not [StringComparer]::OrdinalIgnoreCase.Equals($fullPath,$expectedSystemPath) -or
            (($systemItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw (New-CvrNativeProcessException -Role $Role -Reason 'identity-mismatch' -TreeStopped $true -TimedOut $false -ElapsedMilliseconds $DeadlineWatch.ElapsedMilliseconds)
        }
    } else {
        if ($ExpectedSha256 -notmatch '^[0-9a-f]{64}$' -or
            (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $ExpectedSha256.ToLowerInvariant()) {
            throw (New-CvrNativeProcessException -Role $Role -Reason 'identity-mismatch' -TreeStopped $true -TimedOut $false -ElapsedMilliseconds $DeadlineWatch.ElapsedMilliseconds)
        }
    }
    $startWatch = [Diagnostics.Stopwatch]::StartNew()
    Write-Host "STCVRC_NATIVE_PROCESS role=$Role stage=start outcome=running timedOut=false treeStopped=false"
    try {
        $job = [Stcvrc.CvrJobProcess]::Start($fullPath,[string[]]$ArgumentList,$fullWorkingDirectory,$CleanupTimeoutMilliseconds,[bool]$VisibleWindow.IsPresent,[bool]$DetachedConsole.IsPresent)
        return [PSCustomObject]@{
            Role = $Role
            Job = $job
            DeadlineWatch = $DeadlineWatch
            DeadlineMilliseconds = $DeadlineMilliseconds
            CleanupTimeoutMilliseconds = $CleanupTimeoutMilliseconds
            StartWatch = $startWatch
            FilePath = $fullPath
            Completed = $false
            Closed = $false
        }
    } catch {
        $stopUnconfirmed = $true
        $reason = 'launch-failed'
        if ($_.Exception -is [Stcvrc.CvrJobStartException]) {
            $stopUnconfirmed = [bool]$_.Exception.StopUnconfirmed
            $reason = 'launch-failed'
        }
        $startWatch.Stop()
        Write-Host "STCVRC_NATIVE_PROCESS role=$Role stage=start outcome=failure timedOut=false treeStopped=$(-not $stopUnconfirmed) elapsedMs=$($startWatch.ElapsedMilliseconds)"
        throw (New-CvrNativeProcessException -Role $Role -Reason $reason -TreeStopped (-not $stopUnconfirmed) -TimedOut $false -ElapsedMilliseconds $startWatch.ElapsedMilliseconds)
    }
}

function Get-CvrNativeJobProcessSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$NativeProcess)
    if ($NativeProcess.Closed) { throw 'Native process handle is already closed.' }
    return $NativeProcess.Job.GetSnapshot()
}

function Get-CvrNativeJobProcessIdSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$NativeProcess)
    if ($NativeProcess.Closed) { throw 'Native process handle is already closed.' }
    return $NativeProcess.Job.GetProcessIdSnapshot()
}

function Stop-CvrNativeJobProcess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$NativeProcess)
    if ($NativeProcess.Closed) { throw 'Native process handle is already closed.' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $result = $null
    try { $result = $NativeProcess.Job.TerminateAndWait([int]$NativeProcess.CleanupTimeoutMilliseconds) }
    catch {
        $watch.Stop()
        Write-Host "STCVRC_NATIVE_PROCESS role=$($NativeProcess.Role) stage=cleanup outcome=failure timedOut=false treeStopped=false elapsedMs=$($watch.ElapsedMilliseconds)"
        throw (New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds $watch.ElapsedMilliseconds)
    }
    $watch.Stop()
    $outcome = if ($result.TreeStopped) { 'success' } else { 'failure' }
    $exit = if ($result.HasExitCode) { [string]$result.ExitCode } else { 'none' }
    Write-Host "STCVRC_NATIVE_PROCESS role=$($NativeProcess.Role) stage=cleanup outcome=$outcome timedOut=$($result.TimedOut.ToString().ToLowerInvariant()) treeStopped=$($result.TreeStopped.ToString().ToLowerInvariant()) exitCode=$exit activeProcesses=$($result.ActiveProcesses) elapsedMs=$($watch.ElapsedMilliseconds)"
    $NativeProcess.Completed = [bool]$result.TreeStopped
    return $result
}

function Complete-CvrNativeJobProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$NativeProcess,
        [Parameter(Mandatory)][ValidateRange(1,120000)][int]$OperationTimeoutMilliseconds
    )
    if ($NativeProcess.Closed) { throw 'Native process handle is already closed.' }
    $remaining = Get-CvrNativeRemainingMilliseconds -DeadlineWatch $NativeProcess.DeadlineWatch -DeadlineMilliseconds $NativeProcess.DeadlineMilliseconds -PolicyMilliseconds $OperationTimeoutMilliseconds
    if ($remaining -lt 1) { $remaining = 1 }
    $result = $null
    try {
        $result = $NativeProcess.Job.WaitForTree([int]$remaining,[int]$NativeProcess.CleanupTimeoutMilliseconds)
    } catch {
        $NativeProcess.Completed = $false
        Write-Host "STCVRC_NATIVE_PROCESS role=$($NativeProcess.Role) stage=wait outcome=failure timedOut=false treeStopped=false elapsedMs=$($NativeProcess.DeadlineWatch.ElapsedMilliseconds)"
        throw (New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'job-query' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds $NativeProcess.DeadlineWatch.ElapsedMilliseconds)
    }
    $NativeProcess.Completed = [bool]$result.TreeStopped
    $timedOut = [bool]$result.TimedOut -or ($NativeProcess.DeadlineWatch.ElapsedMilliseconds -ge $NativeProcess.DeadlineMilliseconds)
    if ($timedOut) { $script:nativeWaitTimedOut = $true }
    $outcome = if ($result.TreeStopped -and -not $timedOut -and $result.HasExitCode -and $result.ExitCode -eq 0) { 'success' } elseif ($timedOut) { 'timeout' } else { 'failure' }
    $exit = if ($result.HasExitCode) { [string]$result.ExitCode } else { 'none' }
    Write-Host "STCVRC_NATIVE_PROCESS role=$($NativeProcess.Role) stage=wait outcome=$outcome timedOut=$($timedOut.ToString().ToLowerInvariant()) treeStopped=$($result.TreeStopped.ToString().ToLowerInvariant()) rootExited=$($result.RootExited.ToString().ToLowerInvariant()) activeProcesses=$($result.ActiveProcesses) exitCode=$exit elapsedMs=$($NativeProcess.DeadlineWatch.ElapsedMilliseconds)"
    if (-not $result.TreeStopped) {
        throw (New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $timedOut -ExitCode $(if ($result.HasExitCode) { [int]$result.ExitCode } else { $null }) -ElapsedMilliseconds $NativeProcess.DeadlineWatch.ElapsedMilliseconds)
    }
    if ($timedOut) {
        throw (New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'operation-timeout' -TreeStopped $true -TimedOut $true -ExitCode $(if ($result.HasExitCode) { [int]$result.ExitCode } else { $null }) -ElapsedMilliseconds $NativeProcess.DeadlineWatch.ElapsedMilliseconds)
    }
    if ($result.FailureReason -and $result.FailureReason -cne 'none') {
        $reason = if ($result.FailureReason -ceq 'job-termination') { 'job-termination' } else { 'job-query' }
        throw (New-CvrNativeProcessException -Role $NativeProcess.Role -Reason $reason -TreeStopped $true -TimedOut $false -ExitCode $(if ($result.HasExitCode) { [int]$result.ExitCode } else { $null }) -ElapsedMilliseconds $NativeProcess.DeadlineWatch.ElapsedMilliseconds)
    }
    if (-not $result.HasExitCode -or $result.ExitCode -ne 0) {
        throw (New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'process-exit' -TreeStopped $true -TimedOut $false -ExitCode $(if ($result.HasExitCode) { [int]$result.ExitCode } else { $null }) -ElapsedMilliseconds $NativeProcess.DeadlineWatch.ElapsedMilliseconds)
    }
    return $result
}

function Close-CvrNativeJobProcess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$NativeProcess)
    if ($NativeProcess.Closed) { return }
    try { $NativeProcess.Job.Dispose() }
    finally { $NativeProcess.Closed = $true }
}

function Stop-CvrNativeProcessTree {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$NativeProcess,
        [ValidateRange(1,120000)][int]$GraceWaitMilliseconds = 1000
    )

    $result = $null
    $failure = $null
    $confirmed = $false
    try {
        $result = Get-CvrNativeJobProcessSnapshot -NativeProcess $NativeProcess
        if (-not [bool]$result.TreeStopped) {
            # WaitForTree applies its bounded grace, then an explicit bounded job termination.
            # Dispose/kill-on-close is never treated as proof of closure.
            $result = $NativeProcess.Job.WaitForTree([int]$GraceWaitMilliseconds,[int]$NativeProcess.CleanupTimeoutMilliseconds)
        }
        $active = [uint64]$result.ActiveProcesses
        $confirmed = ([bool]$result.TreeStopped -and [bool]$result.RootExited -and $active -eq 0)
        if (-not $confirmed) {
            $failure = New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut ([bool]$result.TimedOut) -ExitCode $(if ($result.HasExitCode) { [int]$result.ExitCode } else { $null }) -ElapsedMilliseconds ([long]$NativeProcess.DeadlineWatch.ElapsedMilliseconds)
        }
    } catch {
        $exception = $_.Exception
        if ($exception -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$exception.TreeStopped) { $failure = $exception }
        else {
            $failure = New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds ([long]$NativeProcess.DeadlineWatch.ElapsedMilliseconds)
        }
        $confirmed = $false
    }

    if ($NativeProcess.StartWatch -and $NativeProcess.StartWatch.IsRunning) { $NativeProcess.StartWatch.Stop() }
    if (-not $NativeProcess.Closed) {
        try { Close-CvrNativeJobProcess -NativeProcess $NativeProcess }
        catch {
            if ($confirmed) {
                $failure = New-CvrNativeProcessException -Role $NativeProcess.Role -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds ([long]$NativeProcess.DeadlineWatch.ElapsedMilliseconds)
                $confirmed = $false
            }
        }
    }
    $rootExited = if ($result) { [bool]$result.RootExited } else { $false }
    $activeText = if ($result) { [string]$result.ActiveProcesses } else { 'unknown' }
    $timedOut = if ($result) { [bool]$result.TimedOut } else { $false }
    $outcome = if ($confirmed) { 'PASS' } else { 'FAIL' }
    $closure = if ($confirmed) { 'confirmed' } else { 'unconfirmed' }
    Write-Host "STCVRC_NATIVE_TREE role=$($NativeProcess.Role) rootExited=$($rootExited.ToString().ToLowerInvariant()) activeProcesses=$activeText treeClosure=$closure timedOut=$($timedOut.ToString().ToLowerInvariant()) result=$outcome"
    return [PSCustomObject]@{ confirmed=[bool]$confirmed; result=$result; exception=$failure }
}

function Invoke-CvrPinnedNativeHelper {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('2.5.8','2.5.10')][string]$Version,
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [ValidateRange(1,120000)][int]$OperationTimeoutMilliseconds = 60000,
        [ValidateRange(100,30000)][int]$CleanupTimeoutMilliseconds = 10000,
        [Diagnostics.Stopwatch]$DeadlineWatch,
        [ValidateRange(0,600000)][int]$DeadlineMilliseconds = 0
    )
    if ([IO.Path]::GetFileName($FilePath) -cne 'clash-verge-service-install.exe' -or
        $ExpectedSha256 -notmatch '^[0-9a-f]{64}$') {
        throw (New-CvrNativeProcessException -Role "helper-$Version" -Reason 'identity-mismatch' -TreeStopped $true -TimedOut $false)
    }
    return Invoke-CvrNativeJobProcess -Role "helper-$Version" -FilePath $FilePath -ExpectedSha256 $ExpectedSha256 -ArgumentList $ArgumentList -WorkingDirectory (Split-Path -Parent $FilePath) -OperationTimeoutMilliseconds $OperationTimeoutMilliseconds -CleanupTimeoutMilliseconds $CleanupTimeoutMilliseconds -DeadlineWatch $DeadlineWatch -DeadlineMilliseconds $DeadlineMilliseconds
}

function Invoke-CvrNativeJobProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('installer-2.5.8','installer-2.5.10','helper-2.5.8','helper-2.5.10','sc-stop','sc-delete','fixture-helper')][string]$Role,
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [string]$ExpectedSha256,
        [ValidateRange(1,120000)][int]$OperationTimeoutMilliseconds = 60000,
        [ValidateRange(100,30000)][int]$CleanupTimeoutMilliseconds = 10000,
        [Diagnostics.Stopwatch]$DeadlineWatch,
        [ValidateRange(0,600000)][int]$DeadlineMilliseconds = 0
    )
    $ownsWatch = $false
    if (-not $DeadlineWatch) { $DeadlineWatch = [Diagnostics.Stopwatch]::StartNew(); $ownsWatch = $true }
    if (-not $DeadlineMilliseconds) { $DeadlineMilliseconds = $OperationTimeoutMilliseconds }
    $nativeProcess = $null
    try {
        $nativeProcess = Start-CvrNativeJobProcess -Role $Role -FilePath $FilePath -ArgumentList $ArgumentList -WorkingDirectory $WorkingDirectory -ExpectedSha256 $ExpectedSha256 -DeadlineWatch $DeadlineWatch -DeadlineMilliseconds $DeadlineMilliseconds -CleanupTimeoutMilliseconds $CleanupTimeoutMilliseconds
        return Complete-CvrNativeJobProcess -NativeProcess $nativeProcess -OperationTimeoutMilliseconds $OperationTimeoutMilliseconds
    } catch {
        $exception = $_.Exception
        if ($nativeProcess -and -not $nativeProcess.Completed -and -not (Test-CvrNativeJobStopUnconfirmed -ErrorValue $exception)) {
            try {
                $cleanup = Stop-CvrNativeJobProcess -NativeProcess $nativeProcess
                if (-not $cleanup.TreeStopped) {
                    throw (New-CvrNativeProcessException -Role $Role -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $true -ElapsedMilliseconds $DeadlineWatch.ElapsedMilliseconds)
                }
            } catch {
                if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $_) { throw }
            }
        }
        if ($exception -is [Stcvrc.CvrNativeProcessException]) { throw $exception }
        throw (New-CvrNativeProcessException -Role $Role -Reason 'launch-failed' -TreeStopped (-not $nativeProcess -or [bool]$nativeProcess.Completed) -TimedOut $false -ElapsedMilliseconds $DeadlineWatch.ElapsedMilliseconds)
    } finally {
        if ($nativeProcess) { Close-CvrNativeJobProcess -NativeProcess $nativeProcess }
        if ($ownsWatch) { $DeadlineWatch.Stop() }
    }
}
