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
using System.Text;

public class StcvrcNativeWaitFixture : WebSocket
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

public sealed class StcvrcNativeWrongIdReplyFixture : StcvrcNativeWaitFixture
{
    private readonly int _secondReplyDelayMilliseconds;
    private int _replyCount;

    public StcvrcNativeWrongIdReplyFixture(int secondReplyDelayMilliseconds) : base(true)
    {
        _secondReplyDelayMilliseconds = secondReplyDelayMilliseconds;
        _replyCount = 0;
    }

    public int ReplyCount { get { return _replyCount; } }

    public override Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken)
    {
        int index = _replyCount;
        _replyCount++;
        if (index > 1)
            throw new InvalidOperationException("Fixture received more than two replies.");
        if (index == 1)
            Thread.Sleep(_secondReplyDelayMilliseconds);

        string json = "{" + ((char)34).ToString() + "id" + ((char)34).ToString() + ":" + (900 + index).ToString() + "}";
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        if (bytes.Length > buffer.Count)
            throw new InvalidOperationException("Fixture reply exceeds the requested receive segment.");
        Array.Copy(bytes, 0, buffer.Array, buffer.Offset, bytes.Length);
        return Task.FromResult(new WebSocketReceiveResult(bytes.Length, WebSocketMessageType.Text, true));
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


function Test-CvrNativeWaitProcessIdentity {
    param([int]$ProcessId, [long]$StartTimeUtcTicks)
    $process = $null
    try {
        $process = [Diagnostics.Process]::GetProcessById($ProcessId)
        $process.Refresh()
        if ($process.HasExited) { return $false }
        return ([long]$process.StartTime.ToUniversalTime().Ticks -eq $StartTimeUtcTicks)
    } catch [System.ArgumentException] {
        return $false
    } catch [System.InvalidOperationException] {
        return $false
    } finally {
        if ($process) { $process.Dispose() }
    }
}

function Stop-CvrNativeWaitProcessIdentity {
    param([int]$ProcessId, [long]$StartTimeUtcTicks, [int]$TimeoutMilliseconds = 10000)
    $process = $null
    try {
        $process = [Diagnostics.Process]::GetProcessById($ProcessId)
    } catch [System.ArgumentException] {
        return $true
    } catch {
        return $false
    }
    try {
        $process.Refresh()
        try {
            $actualStartTicks = [long]$process.StartTime.ToUniversalTime().Ticks
        } catch [System.InvalidOperationException] {
            return $true
        }
        if ($actualStartTicks -ne $StartTimeUtcTicks) { return $true }
        if ($process.HasExited) { return $true }
        try {
            $process.Kill()
        } catch [System.InvalidOperationException] {
            $process.Refresh()
            return [bool]$process.HasExited
        }
        $null = $process.WaitForExit($TimeoutMilliseconds)
        $process.Refresh()
        return [bool]$process.HasExited
    } catch {
        return $false
    } finally {
        if ($process) { $process.Dispose() }
    }
}

$red103Failed = $false
$red103Reason = 'not-run'
$red103RootExited = $false
$red103DescendantBefore = $false
$red103DescendantAfter = $false
$red103ChildStopped = $false
$red103TreeKillSucceeded = $false
$red103CleanupVerified = $false
$red103ErrorType = 'none'
$descendantPid = 0
$descendantStartTicks = [long]0
$parentProcess = $null
$parentPid = 0
$parentStartTicks = [long]0
$identityPath = $null
$fixtureTempRoot = $env:RUNNER_TEMP
$identityEnvName = 'STCVRC_NATIVE_WAIT_IDENTITY_PATH'
$priorIdentityEnv = [Environment]::GetEnvironmentVariable($identityEnvName, 'Process')
try {
    if ([string]::IsNullOrWhiteSpace($fixtureTempRoot)) {
        throw 'fixture-temp-unavailable'
    }
    $fixtureId = [Guid]::NewGuid().ToString('N')
    $identityPath = Join-Path $fixtureTempRoot ('stcvrc-native-wait-descendant-' + $fixtureId + '.txt')
    [Environment]::SetEnvironmentVariable($identityEnvName, $identityPath, 'Process')

    $powerShell51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $childScript = @'
$process = Get-Process -Id $PID -ErrorAction Stop
$identity = ([string][int]$PID) + '|' + ([string][long]$process.StartTime.ToUniversalTime().Ticks)
[IO.File]::WriteAllText($env:STCVRC_NATIVE_WAIT_IDENTITY_PATH, $identity, [Text.UTF8Encoding]::new($false))
Start-Sleep -Seconds 60
'@
    $childEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
    $parentScript = @'
$powerShell51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$child = Start-Process -FilePath $powerShell51 -ArgumentList @('-NoLogo','-NoProfile','-EncodedCommand','__CHILD_ENCODED__') -PassThru -WindowStyle Hidden
$deadline = [DateTime]::UtcNow.AddSeconds(10)
while (-not (Test-Path -LiteralPath $env:STCVRC_NATIVE_WAIT_IDENTITY_PATH -PathType Leaf) -and [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 50
}
if (-not (Test-Path -LiteralPath $env:STCVRC_NATIVE_WAIT_IDENTITY_PATH -PathType Leaf)) {
    $child.Refresh()
    if (-not $child.HasExited) {
        try { $child.Kill(); $null = $child.WaitForExit(5000) } catch {}
    }
    exit 4
}
$identity = [IO.File]::ReadAllText($env:STCVRC_NATIVE_WAIT_IDENTITY_PATH)
if ($identity -notmatch ('^' + [regex]::Escape([string][int]$child.Id) + '[|][0-9]+$')) {
    $child.Refresh()
    if (-not $child.HasExited) {
        try { $child.Kill(); $null = $child.WaitForExit(5000) } catch {}
    }
    exit 5
}
exit 0
'@
    $parentScript = $parentScript.Replace('__CHILD_ENCODED__', $childEncoded)
    $parentEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($parentScript))
    $parentProcess = Start-Process -FilePath $powerShell51 -ArgumentList @('-NoLogo','-NoProfile','-EncodedCommand',$parentEncoded) -PassThru -WindowStyle Hidden
    $parentProcess.Refresh()
    $parentPid = [int]$parentProcess.Id
    $parentStartTicks = [long]$parentProcess.StartTime.ToUniversalTime().Ticks
    [Environment]::SetEnvironmentVariable($identityEnvName, $priorIdentityEnv, 'Process')

    if (-not $parentProcess.WaitForExit(15000)) {
        throw 'fixture-parent-did-not-exit'
    }
    $parentProcess.Refresh()
    $red103RootExited = [bool]$parentProcess.HasExited -and ([int]$parentProcess.ExitCode -eq 0)
    if (-not $red103RootExited) { throw 'fixture-parent-exit-invalid' }

    $identity = [IO.File]::ReadAllText($identityPath)
    $identityMatch = [regex]::Match($identity, '^([0-9]+)[|]([0-9]+)$')
    if (-not $identityMatch.Success) { throw 'fixture-descendant-identity-invalid' }
    $descendantPid = [int]::Parse($identityMatch.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
    $descendantStartTicks = [long]::Parse($identityMatch.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture)
    $red103DescendantBefore = Test-CvrNativeWaitProcessIdentity -ProcessId $descendantPid -StartTimeUtcTicks $descendantStartTicks
    if (-not $red103DescendantBefore) { throw 'fixture-descendant-not-live-before-wait' }

    $rootWaitResult = Wait-CvrProcessWithDeadline -Process $parentProcess -TimeoutMilliseconds 300 -CleanupWaitMilliseconds 10000
    $red103ChildStopped = [bool]$rootWaitResult.childStopped
    $red103TreeKillSucceeded = [bool]$rootWaitResult.treeKillSucceeded
    $red103DescendantAfter = Test-CvrNativeWaitProcessIdentity -ProcessId $descendantPid -StartTimeUtcTicks $descendantStartTicks
    if ($red103DescendantAfter -and ($red103ChildStopped -or $red103TreeKillSucceeded)) {
        $red103Failed = $true
        $red103Reason = 'root-exit-overclaims-tree-stop'
    } else {
        $red103Reason = 'tree-stop-claim-consistent'
    }
} catch {
    if (-not $red103Failed) {
        $red103Failed = $true
        $red103Reason = 'fixture-or-helper-error'
        $red103ErrorType = $_.Exception.GetType().Name
    }
} finally {
    try { [Environment]::SetEnvironmentVariable($identityEnvName, $priorIdentityEnv, 'Process') } catch { $red103CleanupVerified = $false }
    if ($descendantPid -le 0 -and $identityPath -and (Test-Path -LiteralPath $identityPath -PathType Leaf)) {
        try {
            $cleanupMatch = [regex]::Match([IO.File]::ReadAllText($identityPath), '^([0-9]+)[|]([0-9]+)$')
            if ($cleanupMatch.Success) {
                $descendantPid = [int]::Parse($cleanupMatch.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
                $descendantStartTicks = [long]::Parse($cleanupMatch.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture)
            }
        } catch { $red103CleanupVerified = $false }
    }
    if ($descendantPid -gt 0 -and $descendantStartTicks -gt 0) {
        try {
            $red103CleanupVerified = Stop-CvrNativeWaitProcessIdentity -ProcessId $descendantPid -StartTimeUtcTicks $descendantStartTicks
        } catch {
            $red103CleanupVerified = $false
        }
    } elseif (-not $red103CleanupVerified) {
        $red103CleanupVerified = ($null -eq $identityPath -or -not (Test-Path -LiteralPath $identityPath -PathType Leaf))
    }
    if ($parentProcess) {
        try {
            $parentProcess.Refresh()
            if (-not $parentProcess.HasExited -and $parentPid -gt 0 -and $parentStartTicks -gt 0) {
                $parentCleanupVerified = Stop-CvrNativeWaitProcessIdentity -ProcessId $parentPid -StartTimeUtcTicks $parentStartTicks
                if (-not $parentCleanupVerified) { $red103CleanupVerified = $false }
            }
        } catch {
            $red103CleanupVerified = $false
        }
        try { $parentProcess.Dispose() } catch { $red103CleanupVerified = $false }
    }
    if ($identityPath) { Remove-Item -LiteralPath $identityPath -Force -ErrorAction SilentlyContinue }
}
if (-not $red103CleanupVerified) {
    $red103Failed = $true
    if ($red103Reason -eq 'tree-stop-claim-consistent') { $red103Reason = 'owned-fixture-cleanup-failed' }
}
Write-Host ("STCVRC_RED issue=103 rootExited=$([bool]$red103RootExited) descendantBefore=$([bool]$red103DescendantBefore) descendantAfter=$([bool]$red103DescendantAfter) childStopped=$([bool]$red103ChildStopped) treeKillSucceeded=$([bool]$red103TreeKillSucceeded) cleanupVerified=$([bool]$red103CleanupVerified) result=$(if ($red103Failed) { 'FAIL' } else { 'PASS' }) reason=$red103Reason errorType=$red103ErrorType")

$red105Failed = $false
$red105TimeoutCaught = $false
$red105NativeWaitTimedOut = $false
$red105ReplyCount = 0
$red105ErrorType = 'none'
$red105Reason = 'not-run'
$socket = $null
try {
    $script:nativeWaitTimedOut = $false
    $socket = [StcvrcNativeWrongIdReplyFixture]::new(900)
    $deadline = [DateTime]::UtcNow.AddMilliseconds(600)
    $commandWatch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $requestBytes = [Text.Encoding]::UTF8.GetBytes('{"id":105,"method":"Runtime.evaluate"}')
        $null = Invoke-CvrCdpRequest -Socket $socket -PacketBytes $requestBytes -ExpectedId 105 -DeadlineUtc $deadline
        $red105Reason = 'request-returned-unexpectedly'
    } catch [TimeoutException] {
        $red105TimeoutCaught = $true
        $red105Reason = 'deadline-expired-after-wrong-id-replies'
    } catch {
        $red105Reason = 'unexpected-exception'
        $red105ErrorType = $_.Exception.GetType().Name
    } finally {
        $commandWatch.Stop()
    }
    $red105ReplyCount = [int]$socket.ReplyCount
    $red105NativeWaitTimedOut = [bool]$script:nativeWaitTimedOut
    if (-not $red105TimeoutCaught -or $red105ReplyCount -ne 2 -or -not $red105NativeWaitTimedOut) {
        $red105Failed = $true
    } else {
        $red105Reason = 'timeout-classified'
    }
    if ($commandWatch.Elapsed.TotalSeconds -gt 5) {
        $red105Failed = $true
        $red105Reason = 'fixture-exceeded-five-second-bound'
    }
} catch {
    $red105Failed = $true
    $red105Reason = 'fixture-or-helper-error'
    $red105ErrorType = $_.Exception.GetType().Name
} finally {
    if ($socket) { $socket.Dispose() }
}
Write-Host ("STCVRC_RED issue=105 successfulWrongIdReplies=$red105ReplyCount timeoutException=$([bool]$red105TimeoutCaught) nativeWaitTimedOut=$([bool]$red105NativeWaitTimedOut) result=$(if ($red105Failed) { 'FAIL' } else { 'PASS' }) reason=$red105Reason errorType=$red105ErrorType")

if ($red103Failed -or $red105Failed) {
    throw 'Expected behavior RED: native wait cleanup/classification gaps remain (see separate issue=103 and issue=105 observations above).'
}

Write-Host 'Native CDP deadlines, child-process cleanup, and sanitized phase diagnostics passed.'
