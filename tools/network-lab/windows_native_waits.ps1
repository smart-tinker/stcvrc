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
