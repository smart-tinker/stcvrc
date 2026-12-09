$ErrorActionPreference = 'Stop'

$helperPath = Join-Path $PSScriptRoot 'windows_native_waits.ps1'
if (-not (Test-Path -LiteralPath $helperPath -PathType Leaf)) {
    throw 'Expected behavior RED: bounded native waits helper is missing.'
}
. $helperPath

$required = @('Connect-CvrWebSocketWithDeadline','Send-CvrWebSocketMessage','Receive-CvrWebSocketMessage','Receive-CvrWebSocketTextMessage','Receive-CvrWebSocketJsonMessage','Invoke-CvrCdpRequest','Close-CvrWebSocketWithDeadline','Wait-CvrProcessWithDeadline','New-CvrNativeDiagnosticLine')
foreach ($name in $required) {
    if (-not (Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "Expected behavior RED: required bounded wait function is missing: $name"
    }
}

if (-not ('StcvrcNativeWaitFixture' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;

public sealed class StcvrcNativeWaitFixture : WebSocket
{
    private readonly byte[][] _receiveChunks;
    private readonly bool _completeSend;
    private int _nextReceiveChunk;

    public StcvrcNativeWaitFixture()
    {
        _receiveChunks = null;
        _completeSend = false;
    }

    public StcvrcNativeWaitFixture(bool completeSend)
    {
        _receiveChunks = null;
        _completeSend = completeSend;
    }

    public StcvrcNativeWaitFixture(byte[][] receiveChunks)
    {
        _receiveChunks = receiveChunks;
        _completeSend = true;
        _nextReceiveChunk = 0;
    }

    private static Task<T> Pending<T>(CancellationToken token)
    {
        var completion = new TaskCompletionSource<T>();
        if (token.CanBeCanceled)
            token.Register(() => completion.TrySetCanceled());
        return completion.Task;
    }

    public override WebSocketCloseStatus? CloseStatus { get { return null; } }
    public override string CloseStatusDescription { get { return null; } }
    public override WebSocketState State { get { return WebSocketState.Open; } }
    public override string SubProtocol { get { return null; } }
    public override void Abort() { }
    public override void Dispose() { }
    public override Task CloseAsync(WebSocketCloseStatus closeStatus, string statusDescription, CancellationToken cancellationToken)
    {
        return Task.CompletedTask;
    }
    public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus, string statusDescription, CancellationToken cancellationToken)
    {
        return Task.CompletedTask;
    }
    public override Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken)
    {
        if (_completeSend)
            return Task.CompletedTask;
        return Pending<object>(cancellationToken);
    }
    public override Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken)
    {
        if (_receiveChunks == null || _nextReceiveChunk >= _receiveChunks.Length)
            return Pending<WebSocketReceiveResult>(cancellationToken);

        var bytes = _receiveChunks[_nextReceiveChunk];
        if (bytes.Length > buffer.Count)
            throw new InvalidOperationException("Fixture frame exceeds the requested receive segment.");
        Array.Copy(bytes, 0, buffer.Array, buffer.Offset, bytes.Length);
        _nextReceiveChunk++;
        var endOfMessage = _nextReceiveChunk == _receiveChunks.Length;
        return Task.FromResult(new WebSocketReceiveResult(bytes.Length, WebSocketMessageType.Text, endOfMessage));
    }
}
'@
}

function Assert-BoundedTimeout {
    param([scriptblock]$Action, [string]$Name)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Action
        throw "Expected $Name to time out."
    } catch [TimeoutException] {
    } finally {
        $watch.Stop()
    }
    if ($watch.Elapsed.TotalSeconds -gt 5) {
        throw "$Name exceeded the five-second fixture bound."
    }
}

$deadline = [DateTime]::UtcNow.AddMilliseconds(300)
$socket = [StcvrcNativeWaitFixture]::new()
Assert-BoundedTimeout -Name 'CDP send' -Action {
    Send-CvrWebSocketMessage -Socket $socket -Bytes ([byte[]]@(1)) -MessageType ([Net.WebSockets.WebSocketMessageType]::Text) -DeadlineUtc $deadline
}
$socket.Dispose()

$socket = [StcvrcNativeWaitFixture]::new($true)
try {
    $sendOutput = @(Send-CvrWebSocketMessage -Socket $socket -Bytes ([byte[]]@(1)) -MessageType ([Net.WebSockets.WebSocketMessageType]::Text) -DeadlineUtc ([DateTime]::UtcNow.AddSeconds(3)))
    $closeOutput = @(Close-CvrWebSocketWithDeadline -Socket $socket -DeadlineUtc ([DateTime]::UtcNow.AddSeconds(3)))
    $operationOutput = @(Invoke-CvrWebSocketOperation -Socket $socket -DeadlineUtc ([DateTime]::UtcNow.AddSeconds(3)) -Operation 'connect' -StartOperation {
        param($token)
        [Threading.Tasks.Task]::CompletedTask
    })
    if ($sendOutput.Count -ne 0 -or $closeOutput.Count -ne 0 -or $operationOutput.Count -ne 0) {
        throw 'Void WebSocket operations emitted success-stream output.'
    }
} finally {
    $socket.Dispose()
}

$deadline = [DateTime]::UtcNow.AddMilliseconds(300)
$socket = [StcvrcNativeWaitFixture]::new()
Assert-BoundedTimeout -Name 'CDP receive' -Action {
    Receive-CvrWebSocketMessage -Socket $socket -DeadlineUtc $deadline
}
$socket.Dispose()

$expectedMessage = '{"id":7,"method":"Runtime.evaluate"}'
$chunks = [byte[][]]::new(2)
$chunks[0] = [Text.Encoding]::UTF8.GetBytes('{"id":7,')
$chunks[1] = [Text.Encoding]::UTF8.GetBytes('"method":"Runtime.evaluate"}')
$socket = [StcvrcNativeWaitFixture]::new($chunks)
$assembledMessage = [Text.StringBuilder]::new()
try {
    do {
        $frame = Receive-CvrWebSocketMessage -Socket $socket -DeadlineUtc ([DateTime]::UtcNow.AddSeconds(3))
        if (-not ($frame.PSObject.Properties.Name -contains 'Buffer')) {
            throw 'Expected behavior RED: bounded WebSocket receive did not preserve the receive buffer.'
        }
        if ($frame.Buffer -isnot [byte[]] -or
            $frame.MessageType -ne [Net.WebSockets.WebSocketMessageType]::Text -or
            $frame.Count -lt 0 -or $frame.Count -gt $frame.Buffer.Length -or
            $frame.EndOfMessage -isnot [bool]) {
            throw 'Bounded WebSocket receive returned invalid frame metadata.'
        }
        [void]$assembledMessage.Append([Text.Encoding]::UTF8.GetString($frame.Buffer, 0, $frame.Count))
    } while (-not $frame.EndOfMessage)
    if ($assembledMessage.ToString() -cne $expectedMessage) {
        throw 'Bounded WebSocket receive changed fragmented CDP message bytes.'
    }
} finally {
    $socket.Dispose()
}

$expectedUnicodeValue = 'caf' + [char]0x00E9
$unicodeReply = '{"id":77,"result":{"result":{"value":"' + $expectedUnicodeValue + '"}}}'
$unicodeBytes = [Text.Encoding]::UTF8.GetBytes($unicodeReply)
$accentOffset = [Array]::IndexOf($unicodeBytes, [byte]0xC3)
if ($accentOffset -lt 0 -or $accentOffset + 1 -ge $unicodeBytes.Length -or $unicodeBytes[$accentOffset + 1] -ne [byte]0xA9) {
    throw 'UTF-8 fragmentation fixture did not locate the expected multi-byte scalar.'
}
$firstChunkLength = $accentOffset + 1
$firstChunk = [byte[]]::new($firstChunkLength)
[Array]::Copy($unicodeBytes, 0, $firstChunk, 0, $firstChunkLength)
$secondChunkLength = $unicodeBytes.Length - $firstChunkLength
$secondChunk = [byte[]]::new($secondChunkLength)
[Array]::Copy($unicodeBytes, $firstChunkLength, $secondChunk, 0, $secondChunkLength)
$unicodeChunks = [byte[][]]::new(2)
$unicodeChunks[0] = $firstChunk
$unicodeChunks[1] = $secondChunk
$socket = [StcvrcNativeWaitFixture]::new($unicodeChunks)
try {
    $requestBytes = [Text.Encoding]::UTF8.GetBytes('{"id":77,"method":"Runtime.evaluate"}')
    $reply = Invoke-CvrCdpRequest -Socket $socket -PacketBytes $requestBytes -ExpectedId 77 -DeadlineUtc ([DateTime]::UtcNow.AddSeconds(3))
    if ($reply.result.result.value -cne $expectedUnicodeValue) {
        throw 'CDP receive changed a UTF-8 scalar split across WebSocket frames.'
    }
} finally {
    $socket.Dispose()
}

$socket = [StcvrcNativeWaitFixture]::new($true)
$deadline = [DateTime]::UtcNow.AddMilliseconds(300)
$commandWatch = [Diagnostics.Stopwatch]::StartNew()
try {
    $requestBytes = [Text.Encoding]::UTF8.GetBytes('{"id":78,"method":"Runtime.evaluate"}')
    $null = Invoke-CvrCdpRequest -Socket $socket -PacketBytes $requestBytes -ExpectedId 78 -DeadlineUtc $deadline
    throw 'CDP request exceeded its absolute deadline without timing out.'
} catch [TimeoutException] {
} finally {
    $commandWatch.Stop()
    $socket.Dispose()
}
if ($commandWatch.Elapsed.TotalSeconds -gt 4) {
    throw 'CDP request exceeded the four-second fixture bound.'
}

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$socket = [Net.WebSockets.ClientWebSocket]::new()
try {
    $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
    $deadline = [DateTime]::UtcNow.AddMilliseconds(300)
    Assert-BoundedTimeout -Name 'CDP connect' -Action {
        Connect-CvrWebSocketWithDeadline -Socket $socket -Uri ([Uri]("ws://127.0.0.1:$port/devtools")) -DeadlineUtc $deadline
    }
} finally {
    $socket.Dispose()
    $listener.Stop()
}

$powerShell51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$child = Start-Process -FilePath $powerShell51 -ArgumentList @('-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 60') -PassThru -WindowStyle Hidden
try {
    $childResult = Wait-CvrProcessWithDeadline -Process $child -TimeoutMilliseconds 300 -CleanupWaitMilliseconds 10000
    if ($childResult.timedOut -isnot [bool] -or -not $childResult.timedOut -or
        $childResult.childStopped -isnot [bool] -or -not $childResult.childStopped) {
        throw 'Bounded child wait did not report timeout and confirmed process stop.'
    }
} finally {
    $child.Refresh()
    if (-not $child.HasExited) { Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue }
    $child.Dispose()
}

$phaseLine = New-CvrNativeDiagnosticLine -Phase 'candidate-exercise' -Event 'start'
if ($phaseLine -notmatch '^STCVRC_DIAG \{') { throw 'Native phase diagnostic prefix is missing.' }
$record = ConvertFrom-Json -InputObject $phaseLine.Substring('STCVRC_DIAG '.Length) -ErrorAction Stop
foreach ($field in @('schema','phase','event','utc','elapsedMs','outcome','exitCode','timedOut','freeMemoryMb','processCount')) {
    if (-not ($record.PSObject.Properties.Name -contains $field)) { throw "Native phase diagnostic field is missing: $field" }
}
if ($record.schema -ne 1 -or $record.phase -cne 'candidate-exercise' -or $record.event -cne 'start') {
    throw 'Native phase diagnostic identity is invalid.'
}
if ($phaseLine -match '(?i)\\[A-Z]:\\\\|profile|secret|commandline|path=') {
    throw 'Native phase diagnostic contains a path, profile, secret, or command line.'
}

$acceptancePath = Join-Path $PSScriptRoot 'windows_native_acceptance.ps1'
$acceptanceSource = [IO.File]::ReadAllText($acceptancePath, [Text.UTF8Encoding]::new($false, $true))
if (-not $acceptanceSource.Contains('Invoke-CvrCdpRequest -Socket $script:cdp -PacketBytes $bytes -ExpectedId $script:cdpId -DeadlineUtc $deadline') -or
    -not $acceptanceSource.Contains('[DateTime]$DeadlineUtc = [DateTime]::MinValue') -or
    -not $acceptanceSource.Contains('[DateTime]::UtcNow.AddSeconds(120)') -or
    -not $acceptanceSource.Contains('Invoke-CvrCommand -Command ''get_runtime_state'' -DeadlineUtc $deadline') -or
    -not $acceptanceSource.Contains('stage=webview-ipc reason=$ipcFailureReason')) {
    throw 'Native acceptance does not preserve the absolute readiness deadline, normal command budget, or sanitized readiness reason.'
}
foreach ($call in @('Connect-CvrWebSocketWithDeadline','Send-CvrWebSocketMessage','Invoke-CvrCdpRequest','Close-CvrWebSocketWithDeadline','Wait-CvrProcessWithDeadline')) {
    if (-not $acceptanceSource.Contains($call)) { throw "Native acceptance does not use bounded CDP helper: $call" }
}
if ($acceptanceSource -match 'ConnectAsync\([^;]*CancellationToken\]::None|SendAsync\([^;]*CancellationToken\]::None|ReceiveAsync\([^;]*CancellationToken\]::None') {
    throw 'Native acceptance retains an unbounded WebSocket wait.'
}

Write-Host 'Native CDP deadlines, child-process cleanup, and sanitized phase diagnostics passed.'
