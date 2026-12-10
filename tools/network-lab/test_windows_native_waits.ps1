$ErrorActionPreference = 'Stop'

function Assert-CvrNativeWaitFixtureRunnerScope {
    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_REPOSITORY -ne 'smart-tinker/stcvrc') {
        throw 'Native wait fixture is restricted to the disposable public STCVRC GitHub runner.'
    }
}
Assert-CvrNativeWaitFixtureRunnerScope

function Assert-CvrRunnerScopeBehavior {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][scriptblock]$Guard,
        [Parameter(Mandatory)][string]$ExpectedMessage,
        [Parameter(Mandatory)][ValidateSet('acceptance','waits')][string]$Entry
    )
    $priorActions = [Environment]::GetEnvironmentVariable('GITHUB_ACTIONS', 'Process')
    $priorRepository = [Environment]::GetEnvironmentVariable('GITHUB_REPOSITORY', 'Process')
    $actionsRejected = $false
    $repositoryRejected = $false
    try {
        [Environment]::SetEnvironmentVariable('GITHUB_ACTIONS', 'false', 'Process')
        [Environment]::SetEnvironmentVariable('GITHUB_REPOSITORY', 'smart-tinker/stcvrc', 'Process')
        try { & $Guard } catch { $actionsRejected = ($_.Exception.Message -ceq $ExpectedMessage) }
        [Environment]::SetEnvironmentVariable('GITHUB_ACTIONS', 'true', 'Process')
        [Environment]::SetEnvironmentVariable('GITHUB_REPOSITORY', 'example/other', 'Process')
        try { & $Guard } catch { $repositoryRejected = ($_.Exception.Message -ceq $ExpectedMessage) }
    } finally {
        [Environment]::SetEnvironmentVariable('GITHUB_ACTIONS', $priorActions, 'Process')
        [Environment]::SetEnvironmentVariable('GITHUB_REPOSITORY', $priorRepository, 'Process')
    }
    if (-not $actionsRejected -or -not $repositoryRejected) { throw "Runner scope guard did not reject both mismatches: $Entry" }
    & $Guard
    Write-Host "STCVRC_SCOPE_GUARD entry=$Entry actionsMismatch=REJECT repositoryMismatch=REJECT normalScope=PASS result=PASS"
}
Assert-CvrRunnerScopeBehavior -Guard { Assert-CvrNativeWaitFixtureRunnerScope } -ExpectedMessage 'Native wait fixture is restricted to the disposable public STCVRC GitHub runner.' -Entry 'waits'

$fixtureSourceForScope = [IO.File]::ReadAllText($PSCommandPath, [Text.UTF8Encoding]::new($false, $true))
$fixtureGuardCallIndex = $fixtureSourceForScope.IndexOf("`nAssert-CvrNativeWaitFixtureRunnerScope`n", [StringComparison]::Ordinal)
$fixtureHelperPathMarker = '$helperPath =' + ' Join-Path'
$fixtureHelperLoadMarker = '. ' + '$helperPath'
$fixtureAddTypeMarker = 'Add-Type' + ' -TypeDefinition'
$fixtureSocketMarker = '[Net.Sockets.TcpListener]' + '::new'
$fixtureProcessMarker = 'Start-Process' + ' -FilePath'
$fixtureHelperPathIndex = $fixtureSourceForScope.IndexOf($fixtureHelperPathMarker, [StringComparison]::Ordinal)
$fixtureHelperLoadIndex = $fixtureSourceForScope.IndexOf($fixtureHelperLoadMarker, [StringComparison]::Ordinal)
$fixtureAddTypeIndex = $fixtureSourceForScope.IndexOf($fixtureAddTypeMarker, [StringComparison]::Ordinal)
$fixtureSocketIndex = $fixtureSourceForScope.IndexOf($fixtureSocketMarker, [StringComparison]::Ordinal)
$fixtureProcessIndex = $fixtureSourceForScope.IndexOf($fixtureProcessMarker, [StringComparison]::Ordinal)
if ($fixtureGuardCallIndex -lt 0 -or $fixtureHelperPathIndex -le $fixtureGuardCallIndex -or
    $fixtureHelperLoadIndex -le $fixtureGuardCallIndex -or $fixtureAddTypeIndex -le $fixtureGuardCallIndex -or
    $fixtureSocketIndex -le $fixtureGuardCallIndex -or $fixtureProcessIndex -le $fixtureGuardCallIndex) {
    throw 'Native wait fixture scope guard must run before loading helpers, creating sockets, or starting processes.'
}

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
    private int _abortCount;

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
    public int AbortCount { get { return _abortCount; } }
    public override void Abort() { Interlocked.Increment(ref _abortCount); }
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
        $childResult.rootExited -isnot [bool] -or -not $childResult.rootExited -or
        $childResult.taskkillReportedSuccess -isnot [bool] -or -not $childResult.taskkillReportedSuccess -or
        $childResult.childStopped -isnot [bool] -or $childResult.childStopped -or
        $childResult.treeKillSucceeded -isnot [bool] -or $childResult.treeKillSucceeded -or
        $childResult.treeClosure -cne 'unconfirmed') {
        throw 'Bounded wait must retain taskkill status without claiming independent tree proof.'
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

$scopeGuardText = 'if ($env:GITHUB_ACTIONS -ne ''true'' -or $env:GITHUB_REPOSITORY -ne ''smart-tinker/stcvrc'')'
$scopeGuardDefinitionIndex = $acceptanceSource.IndexOf('function Assert-CvrNativeAcceptanceRunnerScope', [StringComparison]::Ordinal)
$scopeGuardCallIndex = $acceptanceSource.IndexOf("`nAssert-CvrNativeAcceptanceRunnerScope`n", [StringComparison]::Ordinal)
$sourceInputsIndex = $acceptanceSource.IndexOf('if (-not $env:PR_SOURCE -or -not $env:CUSTOM_CORE', [StringComparison]::Ordinal)
$portPlanInputsIndex = $acceptanceSource.IndexOf('if (-not $env:STCVRC_NATIVE_PORT_PLAN)', [StringComparison]::Ordinal)
$nativeWaitPathIndex = $acceptanceSource.IndexOf('$nativeWaitScript = Join-Path', [StringComparison]::Ordinal)
$nativeWaitLoadIndex = $acceptanceSource.IndexOf('. $nativeWaitScript', [StringComparison]::Ordinal)
if ($acceptanceSource.IndexOf($scopeGuardText, [StringComparison]::Ordinal) -lt 0 -or
    $scopeGuardDefinitionIndex -lt 0 -or $scopeGuardCallIndex -le $scopeGuardDefinitionIndex -or
    $sourceInputsIndex -le $scopeGuardCallIndex -or $portPlanInputsIndex -le $sourceInputsIndex -or
    $nativeWaitPathIndex -le $portPlanInputsIndex -or $nativeWaitLoadIndex -le $nativeWaitPathIndex) {
    throw 'Native acceptance must validate runner scope and required source inputs before loading the wait helper.'
}
$scopeTokens = $null; $scopeParseErrors = $null
$scopeAst = [System.Management.Automation.Language.Parser]::ParseInput($acceptanceSource, [ref]$scopeTokens, [ref]$scopeParseErrors)
if ($scopeParseErrors.Count -gt 0) { throw 'Native acceptance runner-scope source did not parse.' }
$acceptanceGuardAst = $scopeAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Assert-CvrNativeAcceptanceRunnerScope' }, $true)
if (-not $acceptanceGuardAst) { throw 'Native acceptance runner-scope guard is missing.' }
Invoke-Expression $acceptanceGuardAst.Extent.Text
Assert-CvrRunnerScopeBehavior -Guard { Assert-CvrNativeAcceptanceRunnerScope } -ExpectedMessage 'Native acceptance is restricted to the disposable public STCVRC GitHub runner.' -Entry 'acceptance'


function Test-CvrNativeWaitProcessIdentity {
    param([int]$ProcessId, [long]$StartTimeUtcTicks)
    $process = $null
    try {
        $process = [Diagnostics.Process]::GetProcessById($ProcessId)
        $process.Refresh()
        return (-not $process.HasExited -and [long]$process.StartTime.ToUniversalTime().Ticks -eq $StartTimeUtcTicks)
    } catch {
        return $false
    } finally {
        if ($process) { $process.Dispose() }
    }
}
function Stop-CvrNativeWaitProcessIdentity {
    param([int]$ProcessId, [long]$StartTimeUtcTicks)
    $process = $null
    try { $process = [Diagnostics.Process]::GetProcessById($ProcessId) }
    catch [System.ArgumentException] { return $true }
    catch { return $false }
    try {
        $process.Refresh()
        if ([long]$process.StartTime.ToUniversalTime().Ticks -ne $StartTimeUtcTicks) { return $true }
        if (-not $process.HasExited) {
            $process.Kill()
            if (-not $process.WaitForExit(10000)) { return $false }
        }
        $process.Refresh()
        return [bool]$process.HasExited
    } catch { return $false }
    finally { if ($process) { $process.Dispose() } }
}

$red103Failed = $false; $red103Reason = 'not-run'; $red103ErrorType = 'none'
$red103RootExited = $false; $red103DescendantBefore = $false; $red103DescendantAfter = $false
$red103ChildStopped = $false; $red103TreeKillSucceeded = $false; $red103TaskkillReportedSuccess = $false
$red103TreeClosure = 'unknown'; $red103CleanupVerified = $true
$descendantPid = 0; $descendantStartTicks = [long]0; $parentProcess = $null
$parentPid = 0; $parentStartTicks = [long]0; $identityPath = $null
$identityEnvName = 'STCVRC_NATIVE_WAIT_IDENTITY_PATH'
$priorIdentityEnv = [Environment]::GetEnvironmentVariable($identityEnvName, 'Process')
try {
    if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { throw 'fixture-temp-unavailable' }
    $identityPath = Join-Path $env:RUNNER_TEMP ('stcvrc-native-wait-' + [Guid]::NewGuid().ToString('N') + '.txt')
    [Environment]::SetEnvironmentVariable($identityEnvName, $identityPath, 'Process')
    $powerShell51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $parentScript = @'
$powerShell51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$descendant = Start-Process -FilePath $powerShell51 -ArgumentList @('-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 60') -PassThru -WindowStyle Hidden
try {
    $descendant.Refresh()
    $identity = ([string][int]$descendant.Id) + '|' + ([string][long]$descendant.StartTime.ToUniversalTime().Ticks)
    [IO.File]::WriteAllText($env:STCVRC_NATIVE_WAIT_IDENTITY_PATH, $identity, [Text.UTF8Encoding]::new($false))
    exit 0
} catch {
    $descendant.Refresh()
    if (-not $descendant.HasExited) { try { $descendant.Kill(); $null = $descendant.WaitForExit(5000) } catch {} }
    exit 6
}
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($parentScript))
    $parentProcess = Start-Process -FilePath $powerShell51 -ArgumentList @('-NoLogo','-NoProfile','-EncodedCommand',$encoded) -PassThru -WindowStyle Hidden
    $parentProcess.Refresh()
    $parentPid = [int]$parentProcess.Id
    $parentStartTicks = [long]$parentProcess.StartTime.ToUniversalTime().Ticks
    if (-not $parentProcess.WaitForExit(15000)) { throw 'fixture-parent-did-not-exit' }
    $parentProcess.Refresh()
    $red103RootExited = [bool]$parentProcess.HasExited -and ([int]$parentProcess.ExitCode -eq 0)
    if (-not $red103RootExited) { throw 'fixture-parent-exit-invalid' }
    $identity = [IO.File]::ReadAllText($identityPath)
    $match = [regex]::Match($identity, '^([0-9]+)[|]([0-9]+)$')
    if (-not $match.Success) { throw 'fixture-descendant-identity-invalid' }
    $descendantPid = [int]::Parse($match.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
    $descendantStartTicks = [long]::Parse($match.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture)
    $red103DescendantBefore = Test-CvrNativeWaitProcessIdentity $descendantPid $descendantStartTicks
    if (-not $red103DescendantBefore) { throw 'fixture-descendant-not-live-before-wait' }
    $result = Wait-CvrProcessWithDeadline -Process $parentProcess -TimeoutMilliseconds 300 -CleanupWaitMilliseconds 10000
    $red103RootExited = [bool]$result.rootExited
    $red103ChildStopped = [bool]$result.childStopped
    $red103TreeKillSucceeded = [bool]$result.treeKillSucceeded
    $red103TaskkillReportedSuccess = [bool]$result.taskkillReportedSuccess
    $red103TreeClosure = [string]$result.treeClosure
    $red103DescendantAfter = Test-CvrNativeWaitProcessIdentity $descendantPid $descendantStartTicks
    if (-not $red103RootExited -or -not $red103DescendantBefore -or -not $red103DescendantAfter -or
        $red103ChildStopped -or $red103TreeKillSucceeded -or $red103TreeClosure -cne 'unconfirmed') {
        $red103Failed = $true; $red103Reason = 'root-exit-overclaims-tree-stop'
    } else { $red103Reason = 'root-exited-tree-unconfirmed' }
} catch {
    $red103Failed = $true; $red103Reason = 'fixture-or-helper-error'; $red103ErrorType = $_.Exception.GetType().Name
} finally {
    try { [Environment]::SetEnvironmentVariable($identityEnvName, $priorIdentityEnv, 'Process') } catch { $red103CleanupVerified = $false }
    if ($descendantPid -le 0 -and $identityPath -and (Test-Path -LiteralPath $identityPath -PathType Leaf)) {
        try {
            $match = [regex]::Match([IO.File]::ReadAllText($identityPath), '^([0-9]+)[|]([0-9]+)$')
            if ($match.Success) {
                $descendantPid = [int]::Parse($match.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
                $descendantStartTicks = [long]::Parse($match.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture)
            }
        } catch { $red103CleanupVerified = $false }
    }
    if ($descendantPid -gt 0 -and $descendantStartTicks -gt 0) {
        $red103CleanupVerified = (Stop-CvrNativeWaitProcessIdentity $descendantPid $descendantStartTicks) -and $red103CleanupVerified
    } elseif ($identityPath -and (Test-Path -LiteralPath $identityPath -PathType Leaf)) { $red103CleanupVerified = $false }
    if ($parentProcess) {
        try {
            $parentProcess.Refresh()
            if (-not $parentProcess.HasExited -and $parentPid -gt 0 -and $parentStartTicks -gt 0) {
                if (-not (Stop-CvrNativeWaitProcessIdentity $parentPid $parentStartTicks)) { $red103CleanupVerified = $false }
            }
        } catch { $red103CleanupVerified = $false }
        try { $parentProcess.Dispose() } catch { $red103CleanupVerified = $false }
    }
    if ($identityPath) {
        try { if (Test-Path -LiteralPath $identityPath) { Remove-Item -LiteralPath $identityPath -Force -ErrorAction Stop } } catch { $red103CleanupVerified = $false }
        if (Test-Path -LiteralPath $identityPath) { $red103CleanupVerified = $false }
    }
}
if (-not $red103CleanupVerified) { $red103Failed = $true; if ($red103Reason -eq 'root-exited-tree-unconfirmed') { $red103Reason = 'owned-fixture-cleanup-failed' } }
Write-Host ("STCVRC_CASE issue=103 rootExited=$red103RootExited descendantLiveBefore=$red103DescendantBefore descendantLiveAfter=$red103DescendantAfter childStopped=$red103ChildStopped treeKillSucceeded=$red103TreeKillSucceeded taskkillReportedSuccess=$red103TaskkillReportedSuccess treeClosure=$red103TreeClosure cleanupVerified=$red103CleanupVerified result=$(if ($red103Failed) { 'FAIL' } else { 'PASS' }) reason=$red103Reason errorType=$red103ErrorType")

$red105Failed = $false; $red105TimeoutCaught = $false; $red105NativeWaitTimedOut = $false
$red105ReplyCount = 0; $red105AbortCount = 0; $red105ErrorType = 'none'; $red105Reason = 'not-run'; $socket = $null
try {
    $script:nativeWaitTimedOut = $false
    $socket = [StcvrcNativeWrongIdReplyFixture]::new(900)
    $deadline = [DateTime]::UtcNow.AddMilliseconds(600)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes('{"id":105,"method":"Runtime.evaluate"}')
        $null = Invoke-CvrCdpRequest -Socket $socket -PacketBytes $bytes -ExpectedId 105 -DeadlineUtc $deadline
        $red105Reason = 'request-returned-unexpectedly'
    } catch [TimeoutException] {
        $red105TimeoutCaught = $true; $red105Reason = 'deadline-expired-after-wrong-id-replies'
    } catch {
        $red105Reason = 'unexpected-exception'; $red105ErrorType = $_.Exception.GetType().Name
    } finally { $watch.Stop() }
    $red105ReplyCount = [int]$socket.ReplyCount
    $red105AbortCount = [int]$socket.AbortCount
    $red105NativeWaitTimedOut = [bool]$script:nativeWaitTimedOut
    if (-not $red105TimeoutCaught -or $red105ReplyCount -ne 2 -or $red105AbortCount -lt 1 -or -not $red105NativeWaitTimedOut -or $watch.Elapsed.TotalSeconds -gt 5) {
        $red105Failed = $true
    } else { $red105Reason = 'timeout-classified-and-aborted' }
} catch {
    $red105Failed = $true; $red105Reason = 'fixture-or-helper-error'; $red105ErrorType = $_.Exception.GetType().Name
} finally { if ($socket) { $socket.Dispose() } }
Write-Host ("STCVRC_CASE issue=105 successfulWrongIdReplies=$red105ReplyCount timeoutException=$red105TimeoutCaught abortCount=$red105AbortCount nativeWaitTimedOut=$red105NativeWaitTimedOut result=$(if ($red105Failed) { 'FAIL' } else { 'PASS' }) reason=$red105Reason errorType=$red105ErrorType")

if ($red103Failed -or $red105Failed) {
    throw 'Expected behavior RED: native wait cleanup/classification gaps remain (see separate issue=103 and issue=105 observations above).'
}
$readinessTokens = $null; $readinessParseErrors = $null
$readinessAst = [System.Management.Automation.Language.Parser]::ParseInput($acceptanceSource, [ref]$readinessTokens, [ref]$readinessParseErrors)
if ($readinessParseErrors.Count -gt 0) { throw 'Readiness source parse failed.' }
$waitAst = $readinessAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Wait-ServiceReady' }, $true)
if (-not $waitAst) { throw 'Expected behavior RED: Wait-ServiceReady is missing.' }
$waitText = $waitAst.Extent.Text
$deadlineAnchor = '$deadline = [DateTime]::UtcNow.AddSeconds(45)'
if (-not $waitText.Contains($deadlineAnchor)) { throw 'Expected behavior RED: readiness deadline anchor changed.' }
# Exercise the source function with only its 45-second budget shortened for a fast deterministic fixture.
Invoke-Expression ($waitText.Replace($deadlineAnchor, '$deadline = [DateTime]::UtcNow.AddMilliseconds(80)'))

$script:readinessMode = 'late-reply'
$script:readinessCalls = @()
$script:readinessSleeps = @()
function Invoke-CvrCommand {
    param([string]$Command, [DateTime]$DeadlineUtc = [DateTime]::MinValue)
    $script:readinessCalls += [PSCustomObject]@{ command=$Command; deadlineUtc=$DeadlineUtc; calledUtc=[DateTime]::UtcNow }
    if ($Command -eq 'get_runtime_state') {
        if ($script:readinessMode -eq 'ready') { return [PSCustomObject]@{ mode='service'; service='ready'; serviceUsable=$true } }
        if ($script:readinessMode -eq 'unready') {
            $script:unreadyReadCount++
            if ($script:unreadyReadCount -ge 3) { throw [InvalidOperationException]::new('synthetic-final-read-error') }
            [Threading.Thread]::Sleep(5)
        } else {
            [Threading.Thread]::Sleep(120)
            if ($DeadlineUtc -ne [DateTime]::MinValue -and [DateTime]::UtcNow -ge $DeadlineUtc) {
                throw [TimeoutException]::new('Synthetic readiness reply exceeded its deadline.')
            }
        }
        return [PSCustomObject]@{ mode='service'; service='starting'; serviceUsable=$false }
    }
    if ($Command -eq 'get_core_startup_error') { return 'synthetic diagnostic' }
    throw 'Unexpected readiness command.'
}
function Start-Sleep {
    param([int]$Milliseconds)
    $script:readinessSleeps += $Milliseconds
    $actualMilliseconds = if ($script:readinessMode -eq 'unready') { [Math]::Min(5, $Milliseconds) } else { $Milliseconds }
    [Threading.Thread]::Sleep($actualMilliseconds)
}

$script:nativeWaitTimedOut = $false
$watch = [Diagnostics.Stopwatch]::StartNew()
$lateException = $null
try { $null = Wait-ServiceReady } catch { $lateException = $_.Exception }
$watch.Stop()
$latePoll = @($script:readinessCalls | Where-Object { $_.command -eq 'get_runtime_state' })
$lateDiagnostic = @($script:readinessCalls | Where-Object { $_.command -eq 'get_core_startup_error' })
$lateBudget = ($latePoll.Count -eq 1 -and $latePoll[0].deadlineUtc -ne [DateTime]::MinValue)
$lateNativeWaitTimedOut = [bool]$script:nativeWaitTimedOut
$latePass = ($lateException -is [TimeoutException] -and $lateNativeWaitTimedOut -and $lateBudget -and
    $lateDiagnostic.Count -eq 0 -and $script:readinessSleeps.Count -eq 0 -and $watch.Elapsed.TotalSeconds -lt 1.5)
Write-Host ("STCVRC_CASE issue=101 case=late-reply budgetForwarded=$lateBudget nativeWaitTimedOut=$lateNativeWaitTimedOut diagnosticCallsAfterDeadline=$($lateDiagnostic.Count) pollSleeps=$($script:readinessSleeps.Count) elapsedMs=$($watch.ElapsedMilliseconds) result=$(if ($latePass) { 'PASS' } else { 'RED' })")

$script:readinessMode = 'unready'
$script:readinessCalls = @()
$script:readinessSleeps = @()
$script:nativeWaitTimedOut = $false
$script:unreadyReadCount = 0
$unreadyException = $null
$watch = [Diagnostics.Stopwatch]::StartNew()
try { $null = Wait-ServiceReady } catch { $unreadyException = $_.Exception }
$watch.Stop()
$unreadyPoll = @($script:readinessCalls | Where-Object { $_.command -eq 'get_runtime_state' })
$unreadyDiagnostic = @($script:readinessCalls | Where-Object { $_.command -eq 'get_core_startup_error' })
$unreadyNativeWaitTimedOut = [bool]$script:nativeWaitTimedOut
$unreadyMessage = if ($unreadyException) { [string]$unreadyException.Message } else { '' }
$unreadyTypedTimeout = ($unreadyException -is [TimeoutException])
$unreadyStateRetained = ($unreadyMessage.Contains('lastState=') -and $unreadyMessage.Contains('"service":"starting"'))
$unreadyReadErrorRetained = $unreadyMessage.Contains('lastReadError=synthetic-final-read-error')
$sleepWithinBudget = ($script:readinessSleeps.Count -gt 0 -and
    @($script:readinessSleeps | Where-Object { $_ -le 0 -or $_ -gt 80 }).Count -eq 0)
$unreadyBudget = ($unreadyPoll.Count -gt 0 -and
    @($unreadyPoll | Where-Object { $_.deadlineUtc -eq [DateTime]::MinValue }).Count -eq 0)
$sleepPass = ($unreadyTypedTimeout -and $unreadyNativeWaitTimedOut -and $unreadyStateRetained -and $unreadyReadErrorRetained -and
    $unreadyBudget -and $sleepWithinBudget -and $unreadyDiagnostic.Count -eq 0 -and $watch.Elapsed.TotalSeconds -lt 1.5)
Write-Host ("STCVRC_CASE issue=101 case=bounded-poll-sleep typedTimeout=$unreadyTypedTimeout nativeWaitTimedOut=$unreadyNativeWaitTimedOut lastStateRetained=$unreadyStateRetained lastReadErrorRetained=$unreadyReadErrorRetained budgetForwarded=$unreadyBudget sleepCount=$($script:readinessSleeps.Count) diagnosticCallsAfterDeadline=$($unreadyDiagnostic.Count) result=$(if ($sleepPass) { 'PASS' } else { 'RED' })")

$script:readinessMode = 'ready'
$script:readinessCalls = @()
$script:readinessSleeps = @()
$script:nativeWaitTimedOut = $false
$readyException = $null
$readyState = $null
try { $readyState = Wait-ServiceReady } catch { $readyException = $_.Exception }
$readyPoll = @($script:readinessCalls | Where-Object { $_.command -eq 'get_runtime_state' })
$readyBudget = ($readyPoll.Count -eq 1 -and $readyPoll[0].deadlineUtc -ne [DateTime]::MinValue)
$readyNativeWaitTimedOut = [bool]$script:nativeWaitTimedOut
$readyPass = (-not $readyException -and $readyState -and $readyState.service -eq 'ready' -and
    [bool]$readyState.serviceUsable -and $readyBudget -and -not $readyNativeWaitTimedOut -and $script:readinessSleeps.Count -eq 0)
Write-Host ("STCVRC_CASE issue=101 case=ready-success budgetForwarded=$readyBudget nativeWaitTimedOut=$readyNativeWaitTimedOut stateReady=$([bool]($readyState -and $readyState.service -eq 'ready')) result=$(if ($readyPass) { 'PASS' } else { 'RED' })")

if (-not $latePass -or -not $sleepPass -or -not $readyPass) {
    throw 'Expected behavior RED: Wait-ServiceReady must classify deadline exhaustion and preserve its absolute deadline, last state and read error.'
}


# Issue 106: exercise the real stop and helper seams with only the child launcher shadowed.
function Get-CvrFixtureFunctionText106 {
    param([object]$Ast,[string]$Name)
    $node=$Ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name},$true)
    if(-not $node){throw "Expected behavior RED: production function is missing: $Name"}
    return $node.Extent.Text
}
$installSource106=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows_install_update.ps1'),[Text.UTF8Encoding]::new($false,$true))
$installTokens106=$null;$installErrors106=$null
$installAst106=[System.Management.Automation.Language.Parser]::ParseInput($installSource106,[ref]$installTokens106,[ref]$installErrors106)
if($installErrors106.Count){throw 'Production install/update source parse failed.'}
$installFns106=@{}
foreach($name106 in @('Get-CvrRunnerStopSnapshot','New-CvrRunnerStopUnconfirmed','Stop-CvrRunnerRuntime','Get-CvrServiceInstallHelper')){
    $installFns106[$name106]=Get-CvrFixtureFunctionText106 $installAst106 $name106
}
$stop106=$installFns106['Stop-CvrRunnerRuntime']
if(-not $stop106.Contains('$operationBudgetMilliseconds = 30000') -or -not $stop106.Contains('$proofDeadlineMilliseconds = 40000') -or -not $stop106.Contains('-CleanupTimeoutMilliseconds 10000')){
    throw 'Production stop budget anchors changed.'
}
$stop106=$stop106.Replace('$operationBudgetMilliseconds = 30000','$operationBudgetMilliseconds = 3000')
$stop106=$stop106.Replace('$proofDeadlineMilliseconds = 40000','$proofDeadlineMilliseconds = 6000')
$stop106=$stop106.Replace('-CleanupTimeoutMilliseconds 10000','-CleanupTimeoutMilliseconds 500')
$stop106=$stop106.Replace('$watch = [Diagnostics.Stopwatch]::StartNew()','$watch = [Diagnostics.Stopwatch]::StartNew(); $script:stopWatch106 = $watch')
foreach($name106 in @('Get-CvrRunnerStopSnapshot','New-CvrRunnerStopUnconfirmed','Get-CvrServiceInstallHelper')){Invoke-Expression $installFns106[$name106]}
Invoke-Expression $stop106

$waitSource106=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows_native_waits.ps1'),[Text.UTF8Encoding]::new($false,$true))
$waitTokens106=$null;$waitErrors106=$null
$waitAst106=[System.Management.Automation.Language.Parser]::ParseInput($waitSource106,[ref]$waitTokens106,[ref]$waitErrors106)
if($waitErrors106.Count){throw 'Production native wait source parse failed.'}
$origStart106=(Get-Command Start-CvrNativeJobProcess -CommandType Function).ScriptBlock
$origInvoke106=(Get-Command Invoke-CvrNativeJobProcess -CommandType Function).ScriptBlock
$startText106=(Get-CvrFixtureFunctionText106 $waitAst106 'Start-CvrNativeJobProcess').Replace('function Start-CvrNativeJobProcess {','function Start-CvrNativeJobProcessReal {')
$invokeText106=(Get-CvrFixtureFunctionText106 $waitAst106 'Invoke-CvrNativeJobProcess').Replace('function Invoke-CvrNativeJobProcess {','function Invoke-CvrNativeJobProcessReal {')
Invoke-Expression $startText106
Invoke-Expression $invokeText106
$fixtureRoot106=Join-Path $env:RUNNER_TEMP ("stcvrc-native-waits-106-"+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixtureRoot106)
$script:powerShell106=[IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
$script:powerShellSha106=(Get-FileHash -LiteralPath $script:powerShell106 -Algorithm SHA256).Hash.ToLowerInvariant()
$script:lastJob106=$null;$script:lastPid106=0;$script:lastCreated106=0L
$script:callMode106='';$script:stopCalls106=0;$script:stopRequestPass106=$false;$script:stopUnexpected106=$false
$script:cimTimeouts106=@();$script:helperRequestPass106=$false
$envNames106=@('CVR_258_SERVICE_SHA256','CVR_2510_SERVICE_SHA256','CVR_258_GUI_SHA256','CVR_2510_GUI_SHA256','CVR_258_SERVICE_INSTALL_HELPER_PATH','CVR_258_SERVICE_INSTALL_HELPER_SHA256')
$oldEnv106=@{};foreach($n106 in $envNames106){$oldEnv106[$n106]=[Environment]::GetEnvironmentVariable($n106,'Process')}
$oldVars106=@{serviceData=$script:serviceData;coreSha=$script:coreSha;allowedInstallDirs=$script:allowedInstallDirs;stockProgramFilesCore=$script:stockProgramFilesCore;idleCorePair=$script:idleCorePair;manifest=$script:manifest}
$oldCim106=Get-Command Get-CimInstance -CommandType Function -ErrorAction SilentlyContinue
$issue106Failures=[Collections.Generic.List[string]]::new()
$stopPass106=$false;$helperPass106=$false;$ownedCleanup106=$true
function Start-CvrNativeJobProcess {
    param([string]$Role,[string]$FilePath,[string[]]$ArgumentList,[string]$WorkingDirectory,[string]$ExpectedSha256,[Diagnostics.Stopwatch]$DeadlineWatch,[int]$DeadlineMilliseconds,[int]$CleanupTimeoutMilliseconds=10000)
    $p=Start-CvrNativeJobProcessReal -Role $Role -FilePath $FilePath -ArgumentList $ArgumentList -WorkingDirectory $WorkingDirectory -ExpectedSha256 $ExpectedSha256 -DeadlineWatch $DeadlineWatch -DeadlineMilliseconds $DeadlineMilliseconds -CleanupTimeoutMilliseconds $CleanupTimeoutMilliseconds
    $script:lastJob106=$p;$script:lastPid106=[int]$p.Job.RootProcessId;$script:lastCreated106=[long]$p.Job.StartedUtc.ToFileTimeUtc()
    return $p
}
function Invoke-CvrNativeJobProcess {
    param([string]$Role,[string]$FilePath,[string[]]$ArgumentList,[string]$WorkingDirectory,[string]$ExpectedSha256,[int]$OperationTimeoutMilliseconds=60000,[int]$CleanupTimeoutMilliseconds=10000,[Diagnostics.Stopwatch]$DeadlineWatch,[int]$DeadlineMilliseconds=0)
    if($script:callMode106 -eq 'stop'){
        $script:stopCalls106++
        $sc=[IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\sc.exe'))
        $script:stopRequestPass106=($Role -ceq 'sc-stop' -and [IO.Path]::GetFullPath($FilePath) -ieq $sc -and
            [IO.Path]::GetFullPath($WorkingDirectory) -ieq [IO.Path]::GetDirectoryName($sc) -and
            $ArgumentList.Count -eq 2 -and $ArgumentList[0] -ceq 'stop' -and $ArgumentList[1] -ceq 'clash_verge_service' -and
            $DeadlineMilliseconds -eq 3000 -and $OperationTimeoutMilliseconds -gt 0 -and $OperationTimeoutMilliseconds -le 3000 -and
            $CleanupTimeoutMilliseconds -eq 500 -and [Object]::ReferenceEquals($DeadlineWatch,$script:stopWatch106))
        if(-not $script:stopRequestPass106){$script:stopUnexpected106=$true;throw 'synthetic stop contract mismatch'}
    } elseif($script:callMode106 -eq 'helper'){
        $expected=@('--install-service','--install-core',$script:backup106,'--sha256',$script:coreHash106)
        $same=$ArgumentList.Count -eq $expected.Count
        if($same){for($i106=0;$i106 -lt $expected.Count;$i106++){if([string]$ArgumentList[$i106] -cne [string]$expected[$i106]){$same=$false;break}}}
        $script:helperRequestPass106=($Role -ceq 'helper-2.5.8' -and [IO.Path]::GetFullPath($FilePath) -ceq [IO.Path]::GetFullPath($script:helperPath106) -and
            $ExpectedSha256 -ceq $script:helperHash106 -and $same -and [Object]::ReferenceEquals($DeadlineWatch,$script:helperWatch106) -and
            $DeadlineMilliseconds -eq 1800 -and $OperationTimeoutMilliseconds -eq 1200 -and $CleanupTimeoutMilliseconds -eq 400)
        if(-not $script:helperRequestPass106){throw 'synthetic helper contract mismatch'}
    } else {$script:stopUnexpected106=$true;throw 'unexpected native process role in issue 106 fixture'}
    return Invoke-CvrNativeJobProcessReal -Role 'fixture-helper' -FilePath $script:powerShell106 -ExpectedSha256 $script:powerShellSha106 -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60') -WorkingDirectory (Split-Path -Parent $script:powerShell106) -OperationTimeoutMilliseconds $OperationTimeoutMilliseconds -CleanupTimeoutMilliseconds $CleanupTimeoutMilliseconds -DeadlineWatch $DeadlineWatch -DeadlineMilliseconds $DeadlineMilliseconds
}
function Test-CvrSyntheticRootGone106 {
    param([int]$Id,[long]$Creation)
    if($Id -le 0 -or $Creation -le 0){return $false}
    $timer=[Diagnostics.Stopwatch]::StartNew()
    try{
        while($timer.Elapsed.TotalSeconds -lt 5){
            $p=$null
            try{$p=[Diagnostics.Process]::GetProcessById($Id)}catch [ArgumentException]{return $true}
            if($p.HasExited){$p.Dispose();return $true}
            $path='';try{$path=[string]$p.MainModule.FileName}catch{}
            if(-not $path -or [IO.Path]::GetFullPath($path) -ine $script:powerShell106){$p.Dispose();return $false}
            $r=[Stcvrc.CvrJobProcess]::RequestTerminateExisting($Id,$Creation,$script:powerShell106)
            $p.Dispose()
            if([string]$r.Outcome -notin @('request-sent','already-exited','not-found')){return $false}
            [Threading.Thread]::Sleep(50)
        }
        return $false
    }finally{$timer.Stop()}
}
try{
    $serviceData106=Join-Path $fixtureRoot106 'ProgramData\clash-verge-service'
    [void][IO.Directory]::CreateDirectory((Join-Path $serviceData106 'bin'))
    $serviceImage106=Join-Path $serviceData106 'bin\clash-verge-service.exe'
    [IO.File]::WriteAllBytes($serviceImage106,[Text.Encoding]::ASCII.GetBytes('synthetic pinned service image'))
    $serviceHash106=(Get-FileHash -LiteralPath $serviceImage106 -Algorithm SHA256).Hash.ToLowerInvariant()
    $script:serviceData=$serviceData106;$script:coreSha=('a'*64);$script:allowedInstallDirs=@();$script:stockProgramFilesCore=$null;$script:idleCorePair=$null
    $env:CVR_258_SERVICE_SHA256=$serviceHash106;$env:CVR_2510_SERVICE_SHA256=$serviceHash106;$env:CVR_258_GUI_SHA256=('b'*64);$env:CVR_2510_GUI_SHA256=$env:CVR_258_GUI_SHA256
    $script:syntheticService106=[PSCustomObject]@{Name='clash_verge_service';State='Running';PathName=('"' + [IO.Path]::GetFullPath($serviceImage106) + '"');ProcessId=32123}
    if($oldCim106){throw 'Native wait fixture already shadows Get-CimInstance.'}
    function Get-CimInstance {
        [CmdletBinding()]
        param([string]$ClassName,[string]$Filter,[int]$OperationTimeoutSec)
        $script:cimTimeouts106 += $OperationTimeoutSec
        if($ClassName -ceq 'Win32_Service'){return $script:syntheticService106}
        if($ClassName -ceq 'Win32_Process'){return @()}
        throw 'Unexpected synthetic CIM query.'
    }
    $script:callMode106='stop';$script:nativeWaitTimedOut=$false;$script:lastPid106=0;$script:lastCreated106=0L
    $stopError106=$null
    try{Stop-CvrRunnerRuntime}catch{$stopError106=$_.Exception}
    $stopGone106=Test-CvrSyntheticRootGone106 -Id $script:lastPid106 -Creation $script:lastCreated106
    $ownedCleanup106=$ownedCleanup106 -and $stopGone106
    $stopClassified106=($stopError106 -is [Stcvrc.CvrNativeProcessException] -and $stopError106.Reason -ceq 'runner-stop-unconfirmed' -and -not $stopError106.TreeStopped -and $stopError106.TimedOut)
    $stopCimBounded106=($script:cimTimeouts106.Count -gt 4 -and @($script:cimTimeouts106|Where-Object{$_ -lt 1 -or $_ -gt 6}).Count -eq 0)
    $stopElapsed106=[long]$script:stopWatch106.ElapsedMilliseconds
$stopPass106=($stopClassified106 -and $script:nativeWaitTimedOut -and $stopCimBounded106 -and $script:stopRequestPass106 -and $script:stopCalls106 -eq 1 -and -not $script:stopUnexpected106 -and $stopGone106 -and $stopElapsed106 -le 8000)
    Write-Host ("STCVRC_CASE issue=106 case=service-stop classified=$stopClassified106 timeout=$([bool]$script:nativeWaitTimedOut) sameDeadline=$($script:stopRequestPass106) boundedCim=$stopCimBounded106 elapsedMs=$stopElapsed106 rootGone=$stopGone106 result=$(if($stopPass106){'PASS'}else{'RED'})")
    if(-not $stopPass106){$issue106Failures.Add('service-stop')}
    Microsoft.PowerShell.Management\Remove-Item -Path Function:\Get-CimInstance -ErrorAction Stop

    $payload106=Join-Path $fixtureRoot106 'payload\cvr-2.5.8';$preimage106=Join-Path $fixtureRoot106 'preimage'
    [void][IO.Directory]::CreateDirectory($payload106);[void][IO.Directory]::CreateDirectory($preimage106)
    $script:helperPath106=Join-Path $payload106 'clash-verge-service-install.exe'
    [IO.File]::WriteAllBytes($script:helperPath106,[Text.Encoding]::ASCII.GetBytes('synthetic pinned helper image'))
    $script:helperHash106=(Get-FileHash -LiteralPath $script:helperPath106 -Algorithm SHA256).Hash.ToLowerInvariant()
    $script:backup106=Join-Path $preimage106 'verge-mihomo.exe'
    [IO.File]::WriteAllBytes($script:backup106,[Text.Encoding]::ASCII.GetBytes('synthetic core preimage'))
    $script:coreHash106=(Get-FileHash -LiteralPath $script:backup106 -Algorithm SHA256).Hash.ToLowerInvariant()
    [Environment]::SetEnvironmentVariable('CVR_258_SERVICE_INSTALL_HELPER_PATH',$script:helperPath106,'Process')
    [Environment]::SetEnvironmentVariable('CVR_258_SERVICE_INSTALL_HELPER_SHA256',$script:helperHash106,'Process')
    $script:manifest=[PSCustomObject]@{releases=@([PSCustomObject]@{version='2.5.8';serviceInstallHelperSha256=$script:helperHash106})}
    $lookup106=Get-CvrServiceInstallHelper -Version '2.5.8'
    $script:callMode106='helper';$script:helperWatch106=[Diagnostics.Stopwatch]::StartNew();$script:lastPid106=0;$script:lastCreated106=0L;$script:nativeWaitTimedOut=$false
    $helperError106=$null
    try{$null=Invoke-CvrPinnedNativeHelper -Version '2.5.8' -FilePath $lookup106.path -ExpectedSha256 $lookup106.sha256 -ArgumentList @('--install-service','--install-core',$script:backup106,'--sha256',$script:coreHash106) -OperationTimeoutMilliseconds 1200 -CleanupTimeoutMilliseconds 400 -DeadlineWatch $script:helperWatch106 -DeadlineMilliseconds 1800}catch{$helperError106=$_.Exception}
    $script:helperWatch106.Stop()
    $helperGone106=Test-CvrSyntheticRootGone106 -Id $script:lastPid106 -Creation $script:lastCreated106
    $ownedCleanup106=$ownedCleanup106 -and $helperGone106
    $helperTimedOut106=($helperError106 -is [Stcvrc.CvrNativeProcessException] -and $helperError106.Reason -ceq 'operation-timeout' -and $helperError106.TreeStopped -and $helperError106.TimedOut)
    $helperPass106=($lookup106 -and $script:helperRequestPass106 -and $helperTimedOut106 -and $script:nativeWaitTimedOut -and $helperGone106 -and $script:helperWatch106.ElapsedMilliseconds -le 2600)
    Write-Host ("STCVRC_CASE issue=106 case=pinned-helper pinnedArgs=$($script:helperRequestPass106) timeout=$helperTimedOut106 rootGone=$helperGone106 elapsedMs=$($script:helperWatch106.ElapsedMilliseconds) result=$(if($helperPass106){'PASS'}else{'RED'})")
    if(-not $helperPass106){$issue106Failures.Add('pinned-helper')}
}catch{
    $issue106Failures.Add('fixture-exception')
    Write-Host 'STCVRC_CASE issue=106 case=fixture exceptionType=allowlisted failure=true'
}finally{
    if($script:lastPid106 -gt 0){$ownedCleanup106=(Test-CvrSyntheticRootGone106 -Id $script:lastPid106 -Creation $script:lastCreated106) -and $ownedCleanup106}
    foreach($n106 in $envNames106){[Environment]::SetEnvironmentVariable($n106,$oldEnv106[$n106],'Process')}
    if($oldVars106.ContainsKey('serviceData')){Set-Variable -Scope Script -Name serviceData -Value $oldVars106.serviceData -Force}
    if($oldVars106.ContainsKey('coreSha')){Set-Variable -Scope Script -Name coreSha -Value $oldVars106.coreSha -Force}
    if($oldVars106.ContainsKey('allowedInstallDirs')){Set-Variable -Scope Script -Name allowedInstallDirs -Value $oldVars106.allowedInstallDirs -Force}
    if($oldVars106.ContainsKey('stockProgramFilesCore')){Set-Variable -Scope Script -Name stockProgramFilesCore -Value $oldVars106.stockProgramFilesCore -Force}
    if($oldVars106.ContainsKey('idleCorePair')){Set-Variable -Scope Script -Name idleCorePair -Value $oldVars106.idleCorePair -Force}
    if($oldVars106.ContainsKey('manifest')){Set-Variable -Scope Script -Name manifest -Value $oldVars106.manifest -Force}
    Set-Item -Path Function:\Start-CvrNativeJobProcess -Value $origStart106
    Set-Item -Path Function:\Invoke-CvrNativeJobProcess -Value $origInvoke106
    Microsoft.PowerShell.Management\Remove-Item Function:\Start-CvrNativeJobProcessReal,Function:\Invoke-CvrNativeJobProcessReal,Function:\Get-CimInstance,Function:\Get-CvrFixtureFunctionText106 -ErrorAction SilentlyContinue
    foreach($n106 in @('Get-CvrRunnerStopSnapshot','New-CvrRunnerStopUnconfirmed','Get-CvrServiceInstallHelper','Stop-CvrRunnerRuntime')){Microsoft.PowerShell.Management\Remove-Item -Path ("Function:\"+$n106) -ErrorAction SilentlyContinue}
    if([IO.Directory]::Exists($fixtureRoot106)){if($ownedCleanup106){[IO.Directory]::Delete($fixtureRoot106,$true)}else{Write-Host 'STCVRC_CASE issue=106 case=fixture-cleanup root=runner-ephemeral result=UNKNOWN'}}
}
if(-not $stopPass106 -or -not $helperPass106 -or -not $ownedCleanup106 -or $issue106Failures.Count){
    throw 'Expected behavior RED: bounded service-stop and pinned-helper operations remain incomplete.'
}
Write-Host 'Bounded service stop and pinned recovery helper operations passed.'

Write-Host 'Native CDP deadlines, process cleanup state, and sanitized phase diagnostics passed.'
