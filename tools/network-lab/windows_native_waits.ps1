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
        return $result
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
    $treeKillSucceeded = $false
    try {
        $Process.Refresh()
        if (-not $Process.HasExited) {
            $timedOut = -not [bool]$Process.WaitForExit($TimeoutMilliseconds)
        }
        if (-not $timedOut) {
            $Process.Refresh()
            $childStopped = [bool]$Process.HasExited
            $exitCode = if ($childStopped) { [Nullable[int]]$Process.ExitCode } else { $null }
            $watch.Stop()
            Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'finish' -Stage 'process-cleanup' -ElapsedMs $watch.ElapsedMilliseconds -Outcome 'success' -ExitCode $exitCode -TimedOut $false)
            return [pscustomobject]@{
                processId = $processId
                timedOut = $false
                childStopped = $childStopped
                treeKillSucceeded = $true
                exitCode = $exitCode
                elapsedMs = [long]$watch.ElapsedMilliseconds
            }
        }

        $cleanupWatch = [Diagnostics.Stopwatch]::StartNew()
        $killer = $null
        try {
            $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            $killer = Start-Process -FilePath $taskkill -ArgumentList @('/PID',[string]$processId,'/T','/F') -PassThru -WindowStyle Hidden
            $killerCompleted = [bool]$killer.WaitForExit($CleanupWaitMilliseconds)
            if ($killerCompleted) {
                $treeKillSucceeded = ([int]$killer.ExitCode -eq 0)
            } else {
                try { $killer.Kill() } catch {}
                try { $null = $killer.WaitForExit(250) } catch {}
            }
        } catch {
            $treeKillSucceeded = $false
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
        $childStopped = [bool]$Process.HasExited -and [bool]$treeKillSucceeded
        $exitCode = if ($Process.HasExited) { [Nullable[int]]$Process.ExitCode } else { $null }
        $watch.Stop()
        $outcome = if ($childStopped) { 'success' } else { 'failure' }
        Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'finish' -Stage 'process-cleanup' -ElapsedMs $watch.ElapsedMilliseconds -Outcome $outcome -ExitCode $exitCode -TimedOut $true)
        return [pscustomobject]@{
            processId = $processId
            timedOut = $true
            childStopped = [bool]$childStopped
            treeKillSucceeded = [bool]$treeKillSucceeded
            exitCode = $exitCode
            elapsedMs = [long]$watch.ElapsedMilliseconds
        }
    } catch {
        $watch.Stop()
        Write-Host (New-CvrNativeDiagnosticLine -Phase $phase -Event 'finish' -Stage 'process-cleanup' -ElapsedMs $watch.ElapsedMilliseconds -Outcome 'failure' -TimedOut ([bool]$timedOut))
        throw
    }
}