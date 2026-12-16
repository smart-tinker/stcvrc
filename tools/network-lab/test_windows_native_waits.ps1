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

$required = @('Connect-CvrWebSocketWithDeadline','Send-CvrWebSocketMessage','Receive-CvrWebSocketMessage','Receive-CvrWebSocketTextMessage','Receive-CvrWebSocketJsonMessage','Invoke-CvrCdpRequest','Close-CvrWebSocketWithDeadline','Wait-CvrProcessWithDeadline','New-CvrNativeDiagnosticLine','Get-CvrNativeJobProcessIdSnapshot')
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
foreach ($call in @('Connect-CvrWebSocketWithDeadline','Send-CvrWebSocketMessage','Invoke-CvrCdpRequest','Close-CvrWebSocketWithDeadline')) {
    if (-not $acceptanceSource.Contains($call)) { throw "Native acceptance does not use bounded CDP helper: $call" }
}
foreach ($call in @(
    'Start-CvrNativeJobProcess -Role ''fixture-server''',
    'Start-CvrNativeJobProcess -Role $guiRole',
    'Stop-CvrNativeProcessTree -NativeProcess $script:serverNativeJob',
    'Stop-CvrNativeProcessTree -NativeProcess $script:guiNativeJob'
)) {
    if (-not $acceptanceSource.Contains($call)) { throw "Native acceptance does not contain the bounded native process tree call site: $call" }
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
# Exercise only the extracted function with a synthetic clock; production remains unchanged.
$waitFixtureText = $waitText.Replace($deadlineAnchor, '$deadline = $script:readinessClockNow.AddMilliseconds(80)')
$waitFixtureText = $waitFixtureText.Replace('[DateTime]::UtcNow', '$script:readinessClockNow')
if ($waitFixtureText.Contains('[DateTime]::UtcNow')) { throw 'Readiness fixture clock substitution was incomplete.' }
Invoke-Expression $waitFixtureText

$script:readinessMode = 'late-reply'
$script:readinessClockNow = [DateTime]::UtcNow
$script:readinessCalls = @()
$script:readinessSleeps = @()
function Invoke-CvrCommand {
    param([string]$Command, [DateTime]$DeadlineUtc = [DateTime]::MinValue)
    $script:readinessCalls += [PSCustomObject]@{ command=$Command; deadlineUtc=$DeadlineUtc; calledUtc=$script:readinessClockNow }
    if ($Command -eq 'get_runtime_state') {
        if ($script:readinessMode -eq 'ready') { return [PSCustomObject]@{ mode='service'; service='ready'; serviceUsable=$true } }
        if ($script:readinessMode -eq 'unready') {
            $script:unreadyReadCount++
            if ($script:unreadyReadCount -ge 3) {
                $script:unreadyErrorInjected = $true
                $script:readinessClockNow = $DeadlineUtc
                throw [InvalidOperationException]::new('synthetic-final-read-error')
            }
        } else {
            if ($DeadlineUtc -ne [DateTime]::MinValue) {
                $script:readinessClockNow = $DeadlineUtc.AddMilliseconds(1)
                if ($script:readinessClockNow -ge $DeadlineUtc) {
                    throw [TimeoutException]::new('Synthetic readiness reply exceeded its deadline.')
                }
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
    $script:readinessClockNow = $script:readinessClockNow.AddMilliseconds($actualMilliseconds)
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
$script:readinessClockNow = [DateTime]::UtcNow
$script:readinessCalls = @()
$script:readinessSleeps = @()
$script:nativeWaitTimedOut = $false
$script:unreadyReadCount = 0
$script:unreadyErrorInjected = $false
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
$sleepWithinBudget = ($script:readinessSleeps.Count -eq 2 -and
    $script:readinessSleeps[0] -eq 80 -and $script:readinessSleeps[1] -eq 75 -and
    @($script:readinessSleeps | Where-Object { $_ -le 0 -or $_ -gt 80 }).Count -eq 0)
$unreadyBudget = ($unreadyPoll.Count -eq 3 -and
    @($unreadyPoll | Where-Object { $_.deadlineUtc -eq [DateTime]::MinValue }).Count -eq 0 -and
    @($unreadyPoll | Where-Object { $_.deadlineUtc -ne $unreadyPoll[0].deadlineUtc }).Count -eq 0)
$unreadyErrorInjected = [bool]$script:unreadyErrorInjected
$sleepPass = ($unreadyTypedTimeout -and $unreadyNativeWaitTimedOut -and $unreadyStateRetained -and $unreadyReadErrorRetained -and
    $unreadyErrorInjected -and $unreadyReadCount -eq 3 -and
    $unreadyBudget -and $sleepWithinBudget -and $unreadyDiagnostic.Count -eq 0 -and $watch.Elapsed.TotalSeconds -lt 1.5)
Write-Host ("STCVRC_CASE issue=101 case=bounded-poll-sleep typedTimeout=$unreadyTypedTimeout nativeWaitTimedOut=$unreadyNativeWaitTimedOut lastStateRetained=$unreadyStateRetained lastReadErrorRetained=$unreadyReadErrorRetained errorInjected=$unreadyErrorInjected readCount=$unreadyReadCount budgetForwarded=$unreadyBudget sleep0=$(if($script:readinessSleeps.Count -gt 0){$script:readinessSleeps[0]}else{0}) sleep1=$(if($script:readinessSleeps.Count -gt 1){$script:readinessSleeps[1]}else{0}) sleepCount=$($script:readinessSleeps.Count) diagnosticCallsAfterDeadline=$($unreadyDiagnostic.Count) result=$(if ($sleepPass) { 'PASS' } else { 'RED' })")

$script:readinessMode = 'ready'
$script:readinessClockNow = [DateTime]::UtcNow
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
    $stopOutput106=@(& { try { Stop-CvrRunnerRuntime } catch { $_.Exception } } 6>&1)
    $stopErrors106=@($stopOutput106 | Where-Object { $_ -is [Stcvrc.CvrNativeProcessException] } | Select-Object -First 1)
    $stopError106=if($stopErrors106.Count){$stopErrors106[0]}else{$null}
    $stopDiagnostics106=@($stopOutput106 | Where-Object { $_ -is [Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData } | Where-Object { $_ -like 'STCVRC_RUNNER_STOP state=unconfirmed *' } | Select-Object -First 1)
    $stopDiagnostic106=if($stopDiagnostics106.Count){[string]$stopDiagnostics106[0]}else{''}
    $stopGone106=Test-CvrSyntheticRootGone106 -Id $script:lastPid106 -Creation $script:lastCreated106
    $ownedCleanup106=$ownedCleanup106 -and $stopGone106
    $stopClassified106=($stopError106 -is [Stcvrc.CvrNativeProcessException] -and $stopError106.Reason -ceq 'runner-stop-unconfirmed' -and -not $stopError106.TreeStopped -and $stopError106.TimedOut)
    $stopDiagnosticPattern106='^STCVRC_RUNNER_STOP state=(?<state>unconfirmed|other) stage=(?<stage>cim-read|service-stop|stop-proof|other) reason=(?<reason>timeout|other) timedOut=(?<timedOut>true|false|other) operationMs=(?<operationMs>[0-9]+) proofMs=(?<proofMs>[0-9]+) result=(?<result>FAIL|other)$'
    $stopDiagnosticFields106=[regex]::Match($stopDiagnostic106,$stopDiagnosticPattern106)
    $stopDiagnosticPass106=($stopDiagnosticFields106.Success -and $stopDiagnosticFields106.Groups['state'].Value -ceq 'unconfirmed' -and $stopDiagnosticFields106.Groups['stage'].Value -cin @('cim-read','service-stop','stop-proof') -and $stopDiagnosticFields106.Groups['reason'].Value -ceq 'timeout' -and $stopDiagnosticFields106.Groups['timedOut'].Value -ceq 'true' -and $stopDiagnosticFields106.Groups['result'].Value -ceq 'FAIL')
    $stopDiagnosticSafe106=if($stopDiagnosticFields106.Success){"state=$($stopDiagnosticFields106.Groups['state'].Value) stage=$($stopDiagnosticFields106.Groups['stage'].Value) reason=$($stopDiagnosticFields106.Groups['reason'].Value) timedOut=$($stopDiagnosticFields106.Groups['timedOut'].Value) operationMs=$($stopDiagnosticFields106.Groups['operationMs'].Value) proofMs=$($stopDiagnosticFields106.Groups['proofMs'].Value) result=$($stopDiagnosticFields106.Groups['result'].Value)"}else{'fields=missing'}
    $stopCimBounded106=($script:cimTimeouts106.Count -gt 4 -and @($script:cimTimeouts106|Where-Object{$_ -lt 1 -or $_ -gt 6}).Count -eq 0)
    $stopElapsed106=[long]$script:stopWatch106.ElapsedMilliseconds
$stopPass106=($stopClassified106 -and $stopDiagnosticPass106 -and $script:nativeWaitTimedOut -and $stopCimBounded106 -and $script:stopRequestPass106 -and $script:stopCalls106 -eq 1 -and -not $script:stopUnexpected106 -and $stopGone106 -and $stopElapsed106 -le 8000)
    Write-Host ("STCVRC_CASE issue=106 case=service-stop classified=$stopClassified106 diagnostic=$stopDiagnosticPass106 diagnosticPresent=$($stopDiagnosticFields106.Success) fields=$stopDiagnosticSafe106 timeout=$([bool]$script:nativeWaitTimedOut) sameDeadline=$($script:stopRequestPass106) boundedCim=$stopCimBounded106 elapsedMs=$stopElapsed106 rootGone=$stopGone106 result=$(if($stopPass106){'PASS'}else{'RED'})")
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

# Issue 130: production conhost identity predicate, synthetic rows only.
$pass130=$false;$restore130=$false
$source130=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows_native_acceptance.ps1') -Raw -ErrorAction Stop
$tokens130=$null;$errors130=$null;$ast130=[Management.Automation.Language.Parser]::ParseInput($source130,[ref]$tokens130,[ref]$errors130)
$member130=$ast130.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Test-CvrNativeServerConhostRow'},$true)
if($errors130.Count -ne 0 -or -not $member130){throw 'Issue 130 production conhost predicate is unavailable.'}
$prior130=Get-Command Test-CvrNativeServerConhostRow -CommandType Function -ErrorAction SilentlyContinue;$priorBlock130=if($prior130){$prior130.ScriptBlock}else{$null}
try{
    . ([scriptblock]::Create($member130.Extent.Text))
    $expected130=[IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\conhost.exe'))
    $wrong130=[IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
    $rootPid130=41001;$start130=[DateTime]::UtcNow.ToFileTimeUtc();$goodTime130=[DateTime]::FromFileTimeUtc($start130+10000)
    $valid130=Test-CvrNativeServerConhostRow -Process ([PSCustomObject]@{Name='conhost.exe';ParentProcessId=$rootPid130;ExecutablePath=$expected130;CreationDate=$goodTime130}) -RootProcessId $rootPid130 -RootStartedFileTimeUtc $start130 -ExpectedConhostPath $expected130
    $parent130=Test-CvrNativeServerConhostRow -Process ([PSCustomObject]@{Name='conhost.exe';ParentProcessId=41002;ExecutablePath=$expected130;CreationDate=$goodTime130}) -RootProcessId $rootPid130 -RootStartedFileTimeUtc $start130 -ExpectedConhostPath $expected130
    $path130=Test-CvrNativeServerConhostRow -Process ([PSCustomObject]@{Name='conhost.exe';ParentProcessId=$rootPid130;ExecutablePath=$wrong130;CreationDate=$goodTime130}) -RootProcessId $rootPid130 -RootStartedFileTimeUtc $start130 -ExpectedConhostPath $expected130
    $time130=Test-CvrNativeServerConhostRow -Process ([PSCustomObject]@{Name='conhost.exe';ParentProcessId=$rootPid130;ExecutablePath=$expected130;CreationDate=[DateTime]::FromFileTimeUtc($start130-10000)}) -RootProcessId $rootPid130 -RootStartedFileTimeUtc $start130 -ExpectedConhostPath $expected130
    $pass130=($valid130 -and -not $parent130 -and -not $path130 -and -not $time130)
    Write-Host ("STCVRC_CASE issue=130 case=conhost-identity positive=$valid130 wrongParentRejected=$(-not $parent130) wrongPathRejected=$(-not $path130) earlyCreationRejected=$(-not $time130) result=$(if($pass130){'PASS'}else{'RED'})")
}finally{
    Microsoft.PowerShell.Management\Remove-Item -Path Function:\Test-CvrNativeServerConhostRow -ErrorAction SilentlyContinue
    if($priorBlock130){Set-Item -Path Function:\Test-CvrNativeServerConhostRow -Value $priorBlock130;$restored130=Get-Command Test-CvrNativeServerConhostRow -CommandType Function -ErrorAction SilentlyContinue;$restore130=($restored130 -and [object]::ReferenceEquals($restored130.ScriptBlock,$priorBlock130))}
}
if(-not $pass130 -or ($priorBlock130 -and -not $restore130)){throw 'Expected behavior RED: same-Job conhost identity must be exact and root-parented.'}

# Issue 117: exercise the real Win32_Process DateTime and process-identity path on an owned fixture.
$pass117 = $false
$cleanup117 = $true
$timestampType117 = 'unknown'
$wrongReject117 = $false
$correctRequest117 = $false
$identityDelta117 = [long]::MaxValue
$probePid117 = 0
$probeCreationTicks117 = [long]0
$probeJob117 = $null
$probeWatch117 = [Diagnostics.Stopwatch]::StartNew()
$powerShell117 = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
$powerShellSha117 = (Get-FileHash -LiteralPath $powerShell117 -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
$cimCmdlet117=Get-Command -Name Get-CimInstance -CommandType Cmdlet -ErrorAction Stop
$cimQualifiedName117=[string]$cimCmdlet117.ModuleName+'\Get-CimInstance'
function Get-CvrNativeWaitProbeState117 {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$NativeProcess,[Parameter(Mandatory)][string]$CimCommandName,[Parameter(Mandatory)][int]$ProcessId,[Parameter(Mandatory)][long]$StartFileTimeUtc,[Parameter(Mandatory)][string]$ExpectedPath)
    $active=[uint64][uint32]::MaxValue;$rootExited=$true;$jobQueryValid=$false;$jobPidMatches=$false;$jobStartMatches=$false
    try {
        $job=Get-CvrNativeJobProcessSnapshot -NativeProcess $NativeProcess
        $active=[uint64]$job.ActiveProcesses;$rootExited=[bool]$job.RootExited
        $jobQueryValid=([string]$job.FailureReason -ceq 'none' -and $active -gt 0 -and $active -lt [uint64][uint32]::MaxValue)
        $jobPidMatches=([int]$NativeProcess.Job.RootProcessId -eq $ProcessId)
        $jobStartMatches=([long]$NativeProcess.Job.StartedUtc.ToFileTimeUtc() -eq $StartFileTimeUtc)
    } catch { }
    $cimQueryValid=$false;$processIdMatches=$false;$pathMatches=$false;$creationMatches=$false
    try {
        $rows=@(& $CimCommandName -ClassName 'Win32_Process' -Filter ('ProcessId='+[string]$ProcessId) -OperationTimeoutSec 5 -ErrorAction Stop)
        if($rows.Count -eq 1){
            $cimQueryValid=$true
            $processIdMatches=([int]$rows[0].ProcessId -eq $ProcessId -and [string]$rows[0].Name -ieq 'powershell.exe')
            $pathMatches=[StringComparer]::OrdinalIgnoreCase.Equals([IO.Path]::GetFullPath([string]$rows[0].ExecutablePath),[IO.Path]::GetFullPath($ExpectedPath))
            if($rows[0].CreationDate -is [DateTime]){
                $created=ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $rows[0].CreationDate
                $creationMatches=([Math]::Abs([long]$created-$StartFileTimeUtc) -le 10)
            }
        }
    } catch { }
    return [PSCustomObject]@{JobQueryValid=$jobQueryValid;ActiveProcesses=$active;RootExited=$rootExited;JobPidMatches=$jobPidMatches;JobStartMatches=$jobStartMatches;CimQueryValid=$cimQueryValid;ProcessIdMatches=$processIdMatches;PathMatches=$pathMatches;CreationMatches=$creationMatches}
}
try {
    $probeJob117 = Start-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $powerShell117 -ExpectedSha256 $powerShellSha117 -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60') -WorkingDirectory (Split-Path -Parent $powerShell117) -DeadlineWatch $probeWatch117 -DeadlineMilliseconds 60000 -CleanupTimeoutMilliseconds 10000
    $probePid117 = [int]$probeJob117.Job.RootProcessId
    $probeCreationTicks117 = [long]$probeJob117.Job.StartedUtc.ToFileTimeUtc()
    $rows117 = @(Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$probePid117" -OperationTimeoutSec 5 -ErrorAction Stop)
    if ($rows117.Count -ne 1 -or [int]$rows117[0].ProcessId -ne $probePid117 -or
        [string]$rows117[0].Name -ine 'powershell.exe' -or
        [IO.Path]::GetFullPath([string]$rows117[0].ExecutablePath) -ine $powerShell117) {
        throw 'live-process-identity'
    }
    $timestampType117 = $rows117[0].CreationDate.GetType().Name
    if ($rows117[0].CreationDate -isnot [DateTime]) { throw 'cim-creation-date-not-datetime' }
    $converted117 = ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $rows117[0].CreationDate
    $dmtf117 = [Management.ManagementDateTimeConverter]::ToDmtfDateTime([DateTime]$rows117[0].CreationDate)
    $convertedDmtf117 = ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $dmtf117
    $identityDelta117 = [Math]::Abs([long]$converted117 - $probeCreationTicks117)
    if ($identityDelta117 -gt 10 -or [Math]::Abs([long]$convertedDmtf117 - $probeCreationTicks117) -gt 10) {
        throw 'cim-creation-date-does-not-match-job-start'
    }
$pidList117=Get-CvrNativeJobProcessIdSnapshot -NativeProcess $probeJob117
$rootOccurrences117=@($pidList117.ProcessIds | Where-Object {[uint32]$_ -eq [uint32]$probePid117}).Count
$activeBefore117=[uint64]$pidList117.ActiveBefore;$activeAfter117=[uint64]$pidList117.ActiveAfter
$assignedCount117=[uint64]$pidList117.AssignedCount;$listedCount117=[uint64]$pidList117.ListCount;$processIdsCount117=[uint64]$pidList117.ProcessIds.Length
$pidListCountsValid117=($activeBefore117 -gt 0 -and $activeBefore117 -lt [uint64][uint32]::MaxValue -and $activeAfter117 -gt 0 -and $activeAfter117 -lt [uint64][uint32]::MaxValue -and $assignedCount117 -gt 0 -and $assignedCount117 -lt [uint64][uint32]::MaxValue -and $listedCount117 -gt 0 -and $listedCount117 -lt [uint64][uint32]::MaxValue -and $processIdsCount117 -gt 0 -and $processIdsCount117 -lt [uint64][uint32]::MaxValue)
$pidListAccountingParity117=($activeBefore117 -eq $activeAfter117 -and $activeAfter117 -eq $assignedCount117 -and $assignedCount117 -eq $listedCount117 -and $listedCount117 -eq $processIdsCount117)
$pidListRootOnce117=([uint32]$rootOccurrences117 -eq 1 -and [uint32]$pidList117.RootOccurrences -eq 1)
$pidListPass117=([bool]$pidList117.Complete -and [bool]$pidList117.Stable -and [string]$pidList117.FailureReason -ceq 'none' -and -not [bool]$pidList117.RootExited -and $pidListCountsValid117 -and $pidListAccountingParity117 -and $pidListRootOnce117)
Write-Host ("STCVRC_JOB_PID_LIST scenario=issue117 complete=$($pidList117.Complete) stable=$($pidList117.Stable) countsValid=$pidListCountsValid117 accountingParity=$pidListAccountingParity117 assigned=$assignedCount117 listed=$listedCount117 processIds=$processIdsCount117 activeBefore=$activeBefore117 activeAfter=$activeAfter117 rootOccurrences=$rootOccurrences117 rootOnce=$pidListRootOnce117 result=$(if($pidListPass117){'PASS'}else{'RED'})")
if(-not $pidListPass117){throw 'job-pid-list-not-complete-stable-root-once'}
# Issue 117: exercise sanitized stop-stage diagnostics through the production Stop-CvrRunnerRuntime.
$runnerStopDiagnosticsPass117=$false
$runnerStopDiagnosticsFailures117=[Collections.Generic.List[string]]::new()
$installSource117=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows_install_update.ps1'),[Text.UTF8Encoding]::new($false,$true))
$installTokens117=$null;$installErrors117=$null
$installAst117=[System.Management.Automation.Language.Parser]::ParseInput($installSource117,[ref]$installTokens117,[ref]$installErrors117)
if($installErrors117.Count){throw 'Production install/update source parse failed in issue 117 stop diagnostic fixture.'}
$installNames117=@('Get-CvrRunnerStopSnapshot','New-CvrRunnerStopUnconfirmed','Stop-CvrRunnerRuntime')
$installFns117=@{}
foreach($name117 in $installNames117){
    $node117=$installAst117.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name117},$true)
    if(-not $node117){throw "Expected behavior RED: issue 117 production function is missing: $name117"}
    $installFns117[$name117]=$node117.Extent.Text
}
$priorFunctions117=@{}
$priorFunctionNames117=@($installNames117)+@('Get-CimInstance','Invoke-CvrNativeJobProcess')
foreach($name117 in $priorFunctionNames117){
    $priorCommand117=Get-Command -Name $name117 -CommandType Function -ErrorAction SilentlyContinue
    $priorFunctions117[$name117]=[PSCustomObject]@{Present=($null -ne $priorCommand117);ScriptBlock=$null}
    if($priorCommand117){$priorFunctions117[$name117].ScriptBlock=$priorCommand117.ScriptBlock}
}
if($priorFunctions117['Get-CimInstance'].Present){throw 'Issue 117 runner-stop fixture found an unexpected Get-CimInstance function shadow.'}
$vars117=@{
    serviceData=$script:serviceData;coreSha=$script:coreSha;allowedInstallDirs=$script:allowedInstallDirs
    stockProgramFilesCore=$script:stockProgramFilesCore;idleCorePair=$script:idleCorePair
}
$envNames117=@('CVR_258_SERVICE_SHA256','CVR_2510_SERVICE_SHA256','CVR_258_GUI_SHA256','CVR_2510_GUI_SHA256')
$env117=@{};foreach($name117 in $envNames117){$env117[$name117]=[Environment]::GetEnvironmentVariable($name117,'Process')}
$root117=Join-Path $env:RUNNER_TEMP ('stcvrc-stop-diag-117-'+[guid]::NewGuid().ToString('N'))
$serviceData117=Join-Path $root117 'ProgramData\clash-verge-service'
$serviceExe117=Join-Path $serviceData117 'bin\clash-verge-service.exe'
$script:runnerStopScenario117=''
$script:runnerStopServiceExe117=$serviceExe117
$script:runnerStopPid117=$probePid117
$script:runnerStopCreationDate117=[DateTime]::MinValue
$script:runnerStopNativeCalls117=0
$runnerStopCases117=@(
    [PSCustomObject]@{Scenario='cim-read';Stage='cim-read';Reason='cim-read-failed';TimedOut=$false},
    [PSCustomObject]@{Scenario='service-identity';Stage='service-identity';Reason='service-identity-refused';TimedOut=$false},
    [PSCustomObject]@{Scenario='process-identity';Stage='process-identity';Reason='process-identity-refused';TimedOut=$false},
    [PSCustomObject]@{Scenario='creation-time';Stage='creation-time';Reason='creation-time-invalid';TimedOut=$false},
    [PSCustomObject]@{Scenario='termination-proof';Stage='termination-proof';Reason='termination-unconfirmed';TimedOut=$false}
)
try{
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $serviceExe117))
    [IO.File]::WriteAllBytes($serviceExe117,[Text.Encoding]::ASCII.GetBytes('synthetic pinned service image for sanitized diagnostic fixture'))
    $serviceHash117=(Get-FileHash -LiteralPath $serviceExe117 -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    $script:serviceData=$serviceData117;$script:coreSha=('a'*64);$script:allowedInstallDirs=@();$script:stockProgramFilesCore=$null;$script:idleCorePair=$null
    $env:CVR_258_SERVICE_SHA256=$serviceHash117;$env:CVR_2510_SERVICE_SHA256=$serviceHash117
    $env:CVR_258_GUI_SHA256=('b'*64);$env:CVR_2510_GUI_SHA256=$env:CVR_258_GUI_SHA256
    $script:runnerStopCreationDate117=[DateTime]$rows117[0].CreationDate
    foreach($name117 in $installNames117){Invoke-Expression $installFns117[$name117]}
    function Get-CimInstance {
        [CmdletBinding()]
        param([string]$ClassName,[string]$Filter,[int]$OperationTimeoutSec)
        if($script:runnerStopScenario117 -ceq 'cim-read'){throw 'synthetic CIM read failure'}
        if($ClassName -ceq 'Win32_Service'){
            $serviceName117=if($script:runnerStopScenario117 -ceq 'service-identity'){'unexpected_service'}else{'clash_verge_service'}
            $serviceState117=if($script:runnerStopScenario117 -ceq 'termination-proof'){'Stopped'}else{'Running'}
            return [PSCustomObject]@{Name=$serviceName117;State=$serviceState117;PathName=('"' + [IO.Path]::GetFullPath($script:runnerStopServiceExe117) + '"');ProcessId=$script:runnerStopPid117}
        }
        if($ClassName -ceq 'Win32_Process'){
            if($script:runnerStopScenario117 -ceq 'process-identity'){
                return [PSCustomObject]@{Name='unexpected.exe';ExecutablePath=$script:runnerStopServiceExe117;ProcessId=$script:runnerStopPid117;CreationDate=$script:runnerStopCreationDate117}
            }
            if($script:runnerStopScenario117 -ceq 'creation-time'){
                return [PSCustomObject]@{Name='clash-verge-service.exe';ExecutablePath=$script:runnerStopServiceExe117;ProcessId=$script:runnerStopPid117;CreationDate='invalid-creation-time'}
            }
            if($script:runnerStopScenario117 -ceq 'termination-proof'){
                return [PSCustomObject]@{Name='clash-verge-service.exe';ExecutablePath=$script:runnerStopServiceExe117;ProcessId=$script:runnerStopPid117;CreationDate=$script:runnerStopCreationDate117}
            }
            return @()
        }
        throw 'unexpected synthetic CIM class'
    }
    function Invoke-CvrNativeJobProcess {
        [CmdletBinding()]
        param([string]$Role,[string]$FilePath,[string[]]$ArgumentList,[string]$WorkingDirectory,[string]$ExpectedSha256,[int]$OperationTimeoutMilliseconds=60000,[int]$CleanupTimeoutMilliseconds=10000,[Diagnostics.Stopwatch]$DeadlineWatch,[int]$DeadlineMilliseconds=0)
        $script:runnerStopNativeCalls117++
        throw 'native process launch was not expected in stop diagnostic fixture'
    }
    function Invoke-CvrRunnerStopDiagnostic117 {
        param([string]$Scenario)
        $script:runnerStopScenario117=$Scenario
        $script:nativeWaitTimedOut=$false
        $output117=@(& { try { Stop-CvrRunnerRuntime } catch { $_.Exception } } 6>&1)
        $exception117=@($output117 | Where-Object { $_ -is [Stcvrc.CvrNativeProcessException] } | Select-Object -First 1)
        $exception117=if($exception117.Count){$exception117[0]}else{$null}
        $line117=@($output117 | Where-Object { $_ -is [Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData } | Where-Object { $_ -like 'STCVRC_RUNNER_STOP state=unconfirmed *' } | Select-Object -First 1)
        $line117=if($line117.Count){[string]$line117[0]}else{''}
        return [PSCustomObject]@{Exception=$exception117;Diagnostic=$line117;NativeWaitTimedOut=[bool]$script:nativeWaitTimedOut}
    }
    $probeBaseline117=Get-CvrNativeWaitProbeState117 -NativeProcess $probeJob117 -CimCommandName $cimQualifiedName117 -ProcessId $probePid117 -StartFileTimeUtc $probeCreationTicks117 -ExpectedPath $powerShell117
    $probeBaselinePass117=($probeBaseline117.JobQueryValid -and -not $probeBaseline117.RootExited -and
        $probeBaseline117.JobPidMatches -and $probeBaseline117.JobStartMatches -and $probeBaseline117.CimQueryValid -and
        $probeBaseline117.ProcessIdMatches -and $probeBaseline117.PathMatches -and $probeBaseline117.CreationMatches -and
        $script:runnerStopNativeCalls117 -eq 0)
    Write-Host ("STCVRC_CASE issue=117 case=probe-baseline queryValid=$($probeBaseline117.JobQueryValid) activeProcesses=$($probeBaseline117.ActiveProcesses) rootExited=$($probeBaseline117.RootExited) jobPidMatch=$($probeBaseline117.JobPidMatches) jobStartMatch=$($probeBaseline117.JobStartMatches) cimQueryValid=$($probeBaseline117.CimQueryValid) processPidMatch=$($probeBaseline117.ProcessIdMatches) pathMatch=$($probeBaseline117.PathMatches) creationMatch=$($probeBaseline117.CreationMatches) nativeCalls=$script:runnerStopNativeCalls117 result=$(if($probeBaselinePass117){'PASS'}else{'RED'})")
    if(-not $probeBaselinePass117){throw 'Expected behavior RED: live synthetic process baseline must have valid Job and PID/path/creation identity.'}
    $diagnosticFieldsPattern117='^STCVRC_RUNNER_STOP state=(?<state>unconfirmed) stage=(?<stage>cim-read|service-identity|process-identity|creation-time|termination-proof) reason=(?<reason>cim-read-failed|service-identity-refused|process-identity-refused|creation-time-invalid|termination-unconfirmed) timedOut=(?<timedOut>true|false) operationMs=(?<operationMs>[0-9]+) proofMs=(?<proofMs>[0-9]+) result=(?<result>FAIL)$'
    foreach($case117 in $runnerStopCases117){
        $result117=Invoke-CvrRunnerStopDiagnostic117 -Scenario $case117.Scenario
        $pattern117='^STCVRC_RUNNER_STOP state=unconfirmed stage='+[regex]::Escape($case117.Stage)+' reason='+[regex]::Escape($case117.Reason)+' timedOut='+$case117.TimedOut.ToString().ToLowerInvariant()+' operationMs=[0-9]+ proofMs=[0-9]+ result=FAIL$'
        $typed117=($result117.Exception -is [Stcvrc.CvrNativeProcessException] -and $result117.Exception.Reason -ceq 'runner-stop-unconfirmed' -and -not [bool]$result117.Exception.TreeStopped -and [bool]$result117.Exception.TimedOut -eq [bool]$case117.TimedOut)
        $timeoutFlag117=([bool]$script:nativeWaitTimedOut -eq [bool]$case117.TimedOut)
        $diagnostic117=($result117.Diagnostic -match $pattern117)
        $diagFields117=[regex]::Match([string]$result117.Diagnostic,$diagnosticFieldsPattern117)
        $diagStage117=if($diagFields117.Success){$diagFields117.Groups['stage'].Value}else{'missing'}
        $diagReason117=if($diagFields117.Success){$diagFields117.Groups['reason'].Value}else{'missing'}
        $diagTimedOut117=if($diagFields117.Success){$diagFields117.Groups['timedOut'].Value}else{'missing'}
        $diagOperationMs117=if($diagFields117.Success){$diagFields117.Groups['operationMs'].Value}else{'missing'}
        $diagProofMs117=if($diagFields117.Success){$diagFields117.Groups['proofMs'].Value}else{'missing'}
        $live117=Get-CvrNativeWaitProbeState117 -NativeProcess $probeJob117 -CimCommandName $cimQualifiedName117 -ProcessId $probePid117 -StartFileTimeUtc $probeCreationTicks117 -ExpectedPath $powerShell117
        $activeStable117=([uint64]$live117.ActiveProcesses -eq [uint64]$probeBaseline117.ActiveProcesses)
        $noMutation117=($live117.JobQueryValid -and -not [bool]$live117.RootExited -and $activeStable117 -and
            $live117.JobPidMatches -and $live117.JobStartMatches -and $live117.CimQueryValid -and
            $live117.ProcessIdMatches -and $live117.PathMatches -and $live117.CreationMatches -and
            $script:runnerStopNativeCalls117 -eq 0)
        $casePass117=($typed117 -and $timeoutFlag117 -and $diagnostic117 -and $diagFields117.Success -and $noMutation117)
        Write-Host ("STCVRC_CASE issue=117 case=runner-stop-diagnostic scenario=$($case117.Scenario) timeout=$timeoutFlag117 typed=$typed117 diagnostic=$diagnostic117 diagStage=$diagStage117 diagReason=$diagReason117 diagTimedOut=$diagTimedOut117 diagOperationMs=$diagOperationMs117 diagProofMs=$diagProofMs117 queryValid=$($live117.JobQueryValid) baselineActive=$($probeBaseline117.ActiveProcesses) activeAfter=$($live117.ActiveProcesses) activeStable=$activeStable117 rootExited=$($live117.RootExited) jobPidMatch=$($live117.JobPidMatches) jobStartMatch=$($live117.JobStartMatches) cimQueryValid=$($live117.CimQueryValid) processPidMatch=$($live117.ProcessIdMatches) pathMatch=$($live117.PathMatches) creationMatch=$($live117.CreationMatches) nativeCalls=$script:runnerStopNativeCalls117 noMutation=$noMutation117 result=$(if($casePass117){'PASS'}else{'RED'})")
        if(-not $casePass117){$runnerStopDiagnosticsFailures117.Add($case117.Scenario)}
    }
    $runnerStopDiagnosticsPass117=($runnerStopDiagnosticsFailures117.Count -eq 0 -and $script:runnerStopNativeCalls117 -eq 0)
}finally{
    Microsoft.PowerShell.Management\Remove-Item -Path Function:\Get-CimInstance,Function:\Invoke-CvrNativeJobProcess,Function:\Invoke-CvrRunnerStopDiagnostic117,Function:\Get-CvrRunnerStopSnapshot,Function:\New-CvrRunnerStopUnconfirmed,Function:\Stop-CvrRunnerRuntime -ErrorAction SilentlyContinue
    $restoreMissing117=0;$restoreStale117=0;$restoreUnexpected117=0
    foreach($name117 in $priorFunctionNames117){
        $prior117=$priorFunctions117[$name117]
        try{
            if($prior117.Present){Set-Item -Path ("Function:\"+$name117) -Value $prior117.ScriptBlock}
            else{Microsoft.PowerShell.Management\Remove-Item -Path ("Function:\"+$name117) -ErrorAction SilentlyContinue}
        }catch{$restoreStale117++}
        $restored117=Get-Command -Name $name117 -CommandType Function -ErrorAction SilentlyContinue
        if($prior117.Present){if(-not $restored117){$restoreMissing117++}elseif(-not [object]::ReferenceEquals($restored117.ScriptBlock,$prior117.ScriptBlock)){$restoreStale117++}}
        elseif($restored117){$restoreUnexpected117++}
    }
    $functionsRestored117=($restoreMissing117 -eq 0 -and $restoreStale117 -eq 0 -and $restoreUnexpected117 -eq 0)
    Write-Host ("STCVRC_CASE issue=117 case=function-scope-restore missing=$restoreMissing117 stale=$restoreStale117 unexpected=$restoreUnexpected117 result=$(if($functionsRestored117){'PASS'}else{'RED'})")
    if(-not $functionsRestored117){$runnerStopDiagnosticsPass117=$false}
    foreach($name117 in $envNames117){[Environment]::SetEnvironmentVariable($name117,$env117[$name117],'Process')}
    foreach($name117 in @('serviceData','coreSha','allowedInstallDirs','stockProgramFilesCore','idleCorePair')){if($vars117.ContainsKey($name117)){Set-Variable -Scope Script -Name $name117 -Value $vars117[$name117] -Force}}
    if([IO.Directory]::Exists($root117)){Microsoft.PowerShell.Management\Remove-Item -LiteralPath $root117 -Recurse -Force -ErrorAction Stop}
}
if(-not $runnerStopDiagnosticsPass117){throw 'Expected behavior RED: stop diagnostics must preserve a sanitized stage/reason and typed unconfirmed result.'}

    $wrong117 = [Stcvrc.CvrJobProcess]::RequestTerminateExisting($probePid117,([long]$converted117 + 100),$powerShell117)
    $wrongAllowed117 = Test-CvrNativeTerminationRequest -Result $wrong117
    $wrongSnapshot117=Get-CvrNativeWaitProbeState117 -NativeProcess $probeJob117 -CimCommandName $cimQualifiedName117 -ProcessId $probePid117 -StartFileTimeUtc $probeCreationTicks117 -ExpectedPath $powerShell117
    $wrongOutcome117=if([string]$wrong117.Outcome -ceq 'identity-mismatch'){'identity-mismatch'}else{'other'}
    $wrongReject117=(-not $wrongAllowed117 -and $wrongOutcome117 -ceq 'identity-mismatch' -and $wrongSnapshot117.JobQueryValid -and
        -not [bool]$wrongSnapshot117.RootExited -and [uint64]$wrongSnapshot117.ActiveProcesses -eq [uint64]$probeBaseline117.ActiveProcesses -and
        $wrongSnapshot117.JobPidMatches -and $wrongSnapshot117.JobStartMatches -and $wrongSnapshot117.CimQueryValid -and
        $wrongSnapshot117.ProcessIdMatches -and $wrongSnapshot117.PathMatches -and $wrongSnapshot117.CreationMatches)
    Write-Host ("STCVRC_CASE issue=117 case=wrong-identity outcome=$wrongOutcome117 queryValid=$($wrongSnapshot117.JobQueryValid) baselineActive=$($probeBaseline117.ActiveProcesses) activeAfter=$($wrongSnapshot117.ActiveProcesses) rootExited=$($wrongSnapshot117.RootExited) jobPidMatch=$($wrongSnapshot117.JobPidMatches) jobStartMatch=$($wrongSnapshot117.JobStartMatches) processPidMatch=$($wrongSnapshot117.ProcessIdMatches) pathMatch=$($wrongSnapshot117.PathMatches) creationMatch=$($wrongSnapshot117.CreationMatches) result=$(if($wrongReject117){'PASS'}else{'RED'})")
    $right117 = [Stcvrc.CvrJobProcess]::RequestTerminateExisting($probePid117,[long]$converted117,$powerShell117)
    $rightAllowed117 = Test-CvrNativeTerminationRequest -Result $right117
    $correctOutcome117=if([string]$right117.Outcome -ceq 'request-sent'){'request-sent'}else{'other'}
    $correctRequest117 = ($rightAllowed117 -and $correctOutcome117 -ceq 'request-sent')
    $wait117 = $probeJob117.Job.WaitForTree(5000,10000)
    $treeZero117=([bool]$wait117.TreeStopped -and [bool]$wait117.RootExited -and [uint64]$wait117.ActiveProcesses -eq 0)
    Write-Host ("STCVRC_CASE issue=117 case=correct-identity outcome=$correctOutcome117 treeStopped=$([bool]$wait117.TreeStopped) rootExited=$([bool]$wait117.RootExited) activeProcesses=$([uint64]$wait117.ActiveProcesses) result=$(if($correctRequest117 -and $treeZero117){'PASS'}else{'RED'})")
    $pass117 = ($runnerStopDiagnosticsPass117 -and $timestampType117 -ceq 'DateTime' -and $wrongReject117 -and $correctRequest117 -and $treeZero117)
} catch {
    Write-Host "STCVRC_CASE issue=117 case=cim-datetime exceptionType=$($_.Exception.GetType().Name) result=RED"
} finally {
    if ($probeJob117) {
        try {
            $snapshot117 = Get-CvrNativeJobProcessSnapshot -NativeProcess $probeJob117
            if (-not [bool]$snapshot117.TreeStopped) {
                $null = Stop-CvrNativeJobProcess -NativeProcess $probeJob117
            }
            $final117 = Get-CvrNativeJobProcessSnapshot -NativeProcess $probeJob117
            $cleanup117 = ([bool]$final117.TreeStopped -and [bool]$final117.RootExited -and [uint64]$final117.ActiveProcesses -eq 0)
        } catch { $cleanup117 = $false }
        try { Close-CvrNativeJobProcess -NativeProcess $probeJob117 } catch { $cleanup117 = $false }
    }
    $probeWatch117.Stop()
    if ($probePid117 -gt 0 -and -not $cleanup117) {
        $cleanup117 = -not (Test-CvrNativeWaitProcessIdentity -ProcessId $probePid117 -StartTimeUtcTicks ([long]$probeJob117.Job.StartedUtc.Ticks))
    }
    Microsoft.PowerShell.Management\Remove-Item -Path Function:\Get-CvrNativeWaitProbeState117 -ErrorAction SilentlyContinue
}
$pass117 = $pass117 -and $cleanup117
Write-Host ("STCVRC_CASE issue=117 case=cim-datetime timestampType=$timestampType117 stopDiagnostics=$runnerStopDiagnosticsPass117 wrongIdentityRejected=$wrongReject117 correctIdentityRequest=$correctRequest117 creationDeltaTicks=$identityDelta117 treeCleanup=$cleanup117 result=$(if($pass117){'PASS'}else{'RED'})")
if (-not $pass117) { throw 'Expected behavior RED: live CIM DateTime identity must match the owned Job Object process.' }

# Issue 116: cleanup writes require both owned process trees to be proven closed.
$acceptanceSource116 = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows_native_acceptance.ps1'),[Text.UTF8Encoding]::new($false,$true))
$tokens116=$null;$parseErrors116=$null
$ast116=[System.Management.Automation.Language.Parser]::ParseInput($acceptanceSource116,[ref]$tokens116,[ref]$parseErrors116)
if ($parseErrors116.Count -gt 0) { throw 'Native acceptance source did not parse for the cleanup gate fixture.' }
foreach ($functionName116 in @('Set-CvrNativeProcessTreeClosureFailure','Invoke-CvrNativeTargetCleanup')) {
    $functionAst116=$ast116.Find({param($node)$node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $functionName116},$true)
    if (-not $functionAst116) { throw "Native cleanup gate function is missing: $functionName116" }
    Invoke-Expression $functionAst116.Extent.Text
}
$originalFunctions116=@{}
foreach ($functionName116 in @('Add-Failure','Stop-CvrRunnerRuntime','Start-Sleep','Remove-Item','Get-NetRoute','Remove-NetRoute')) {
    $originalFunctions116[$functionName116]=Get-Command -Name $functionName116 -CommandType Function -ErrorAction SilentlyContinue
}
$oldState116=@{
    closureUnconfirmed=$script:nativeProcessTreeClosureUnconfirmed
    closureFailure=$script:nativeProcessTreeClosureFailure
    subscriptionPath=$script:subscriptionDnsStatePath
    fixtureKeyHash=$script:fixtureSshKeyHash
    fixtureKeyAlias=$script:fixtureSshKeyAlias
    serviceData=$serviceData
}
$cleanupCaseFailures116=[Collections.Generic.List[string]]::new()
$cleanupCounters116=[PSCustomObject]@{serviceStop=0;removeItem=0;routeRead=0;routeRemove=0;failure=0}
function Add-Failure { param([string]$Message) $cleanupCounters116.failure++ }
function Stop-CvrRunnerRuntime { $cleanupCounters116.serviceStop++ }
function Start-Sleep { param([int]$Seconds,[int]$Milliseconds) }
function Remove-Item {
    param([string]$LiteralPath,[switch]$Force,[string]$Path,[switch]$Confirm,[string]$ErrorAction)
    $cleanupCounters116.removeItem++
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
}
function Get-NetRoute {
    param([string]$AddressFamily,[string]$DestinationPrefix,[string]$ErrorAction)
    $cleanupCounters116.routeRead++
    return [PSCustomObject]@{DestinationPrefix='198.18.0.0/16';InterfaceIndex=1;NextHop='0.0.0.0';RouteMetric=1}
}
function Remove-NetRoute {
    param([object]$InputObject,[switch]$Confirm,[string]$ErrorAction)
    $cleanupCounters116.routeRemove++
}
function New-CvrNativeCleanupFixtureJob116 {
    param([string]$Role,[bool]$Unconfirmed)
    $snapshot=[PSCustomObject]@{TreeStopped=(-not $Unconfirmed);RootExited=$true;ActiveProcesses=$(if($Unconfirmed){[uint32]::MaxValue}else{[uint32]0});TimedOut=$Unconfirmed;HasExitCode=$true;ExitCode=0}
    $waitResult=[PSCustomObject]@{TreeStopped=(-not $Unconfirmed);RootExited=$true;ActiveProcesses=$(if($Unconfirmed){[uint32]::MaxValue}else{[uint32]0});TimedOut=$Unconfirmed;HasExitCode=$true;ExitCode=0}
    $job=[PSCustomObject]@{Snapshot=$snapshot;WaitResult=$waitResult;WaitCalls=0;DisposeCalls=0}
    Add-Member -InputObject $job -MemberType ScriptMethod -Name GetSnapshot -Value { return $this.Snapshot }
    Add-Member -InputObject $job -MemberType ScriptMethod -Name WaitForTree -Value { param([int]$waitMilliseconds,[int]$cleanupMilliseconds) $this.WaitCalls++; return $this.WaitResult }
    Add-Member -InputObject $job -MemberType ScriptMethod -Name TerminateAndWait -Value { param([int]$cleanupMilliseconds) return $this.WaitResult }
    Add-Member -InputObject $job -MemberType ScriptMethod -Name Dispose -Value { $this.DisposeCalls++ }
    return [PSCustomObject]@{Role=$Role;Job=$job;DeadlineWatch=[Diagnostics.Stopwatch]::StartNew();StartWatch=$null;Closed=$false;CleanupTimeoutMilliseconds=1000}
}
$nativeCleanup116Pass=$true
$cleanupRoot116=$null
try {
    if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { throw 'fixture-temp-unavailable' }
    $cleanupRoot116=Join-Path $env:RUNNER_TEMP ('stcvrc-native-cleanup-' + [Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($cleanupRoot116)
    $script:serviceData=$cleanupRoot116
    $script:fixtureSshKeyHash=$null;$script:fixtureSshKeyAlias=$null
    $script:subscriptionDnsStatePath=Join-Path $cleanupRoot116 'subscription-dns-state.txt'
    [IO.File]::WriteAllText($script:subscriptionDnsStatePath,'synthetic')
    foreach ($badRole116 in @('fixture-server','gui-2.5.8')) {
        $serverBad116=($badRole116 -ceq 'fixture-server')
        $script:serverNativeJob=New-CvrNativeCleanupFixtureJob116 -Role 'fixture-server' -Unconfirmed $serverBad116
        $script:guiNativeJob=New-CvrNativeCleanupFixtureJob116 -Role 'gui-2.5.8' -Unconfirmed (-not $serverBad116)
        $script:nativeProcessTreeClosureUnconfirmed=$false;$script:nativeProcessTreeClosureFailure=$null
        $cleanupCounters116.serviceStop=0;$cleanupCounters116.removeItem=0;$cleanupCounters116.routeRead=0;$cleanupCounters116.routeRemove=0;$cleanupCounters116.failure=0
        Invoke-CvrNativeTargetCleanup
        $casePass116=($script:nativeProcessTreeClosureUnconfirmed -and
            $script:nativeProcessTreeClosureFailure -is [Stcvrc.CvrNativeProcessException] -and
            -not [bool]$script:nativeProcessTreeClosureFailure.TreeStopped -and
            $cleanupCounters116.serviceStop -eq 0 -and $cleanupCounters116.removeItem -eq 0 -and
            $cleanupCounters116.routeRead -eq 0 -and $cleanupCounters116.routeRemove -eq 0 -and
            (Test-Path -LiteralPath $script:subscriptionDnsStatePath -PathType Leaf) -and
            $script:serverNativeJob.Closed -and $script:guiNativeJob.Closed)
        Write-Host ("STCVRC_CASE issue=116 case=$badRole116-unconfirmed noDependentWrites=$($cleanupCounters116.serviceStop -eq 0 -and $cleanupCounters116.removeItem -eq 0 -and $cleanupCounters116.routeRemove -eq 0) typedLatch=$([bool]($script:nativeProcessTreeClosureFailure -is [Stcvrc.CvrNativeProcessException])) result=$(if($casePass116){'PASS'}else{'RED'})")
        if (-not $casePass116) { $cleanupCaseFailures116.Add($badRole116) }
        $script:serverNativeJob.DeadlineWatch.Stop();$script:guiNativeJob.DeadlineWatch.Stop()
    }

    $script:serverNativeJob=New-CvrNativeCleanupFixtureJob116 -Role 'fixture-server' -Unconfirmed $false
    $script:guiNativeJob=New-CvrNativeCleanupFixtureJob116 -Role 'gui-2.5.8' -Unconfirmed $false
    $script:nativeProcessTreeClosureUnconfirmed=$false;$script:nativeProcessTreeClosureFailure=$null
    $cleanupCounters116.serviceStop=0;$cleanupCounters116.removeItem=0;$cleanupCounters116.routeRead=0;$cleanupCounters116.routeRemove=0;$cleanupCounters116.failure=0
    Invoke-CvrNativeTargetCleanup
    $positivePass116=(-not $script:nativeProcessTreeClosureUnconfirmed -and
        $cleanupCounters116.serviceStop -eq 1 -and $cleanupCounters116.removeItem -eq 1 -and
        $cleanupCounters116.routeRead -eq 1 -and $cleanupCounters116.routeRemove -eq 1 -and
        -not (Test-Path -LiteralPath $script:subscriptionDnsStatePath -PathType Leaf))
    Write-Host ("STCVRC_CASE issue=116 case=both-trees-confirmed gatesOpen=$positivePass116 serviceStop=$($cleanupCounters116.serviceStop) fileRemove=$($cleanupCounters116.removeItem) routeRemove=$($cleanupCounters116.routeRemove) result=$(if($positivePass116){'PASS'}else{'RED'})")
    if (-not $positivePass116) { $cleanupCaseFailures116.Add('positive') }
    $script:serverNativeJob.DeadlineWatch.Stop();$script:guiNativeJob.DeadlineWatch.Stop()
} catch {
    $cleanupCaseFailures116.Add('fixture-exception')
    Write-Host "STCVRC_CASE issue=116 case=cleanup-gate exceptionType=$($_.Exception.GetType().Name) result=RED"
} finally {
    if ($cleanupRoot116 -and [IO.Directory]::Exists($cleanupRoot116)) {
        Microsoft.PowerShell.Management\Remove-Item -LiteralPath $cleanupRoot116 -Recurse -Force -ErrorAction SilentlyContinue
    }
    $script:nativeProcessTreeClosureUnconfirmed=$oldState116.closureUnconfirmed
    $script:nativeProcessTreeClosureFailure=$oldState116.closureFailure
    $script:subscriptionDnsStatePath=$oldState116.subscriptionPath
    $script:fixtureSshKeyHash=$oldState116.fixtureKeyHash
    $script:fixtureSshKeyAlias=$oldState116.fixtureKeyAlias
    $script:serviceData=$oldState116.serviceData
    foreach ($functionName116 in $originalFunctions116.Keys) {
        if ($originalFunctions116[$functionName116]) {
            Set-Item -Path ("Function:\"+$functionName116) -Value $originalFunctions116[$functionName116].ScriptBlock
        } else {
            Microsoft.PowerShell.Management\Remove-Item -Path ("Function:\"+$functionName116) -ErrorAction SilentlyContinue
        }
    }
}
if ($cleanupCaseFailures116.Count) { throw 'Expected behavior RED: native cleanup must close both owned trees before runtime/file/route writes.' }

# Issue 116: preserve an unconfirmed child tree across the native-phase transaction boundary.
$transactionBoundary116Pass = $false
$transactionBoundary116Result = $null
$transactionBoundary116Root = $null
$closureUnconfirmed116=$false
$transactionBoundary116Counters = [PSCustomObject]@{stop=0;installer=0;coreRestore=0;legacyRestore=0;serviceInstall=0;verify=0}
$transactionFunctions116 = @{}
$phaseBoundariesBefore116 = Get-Variable -Name 'phaseBoundaries' -Scope Script -ErrorAction SilentlyContinue
$nativeFailuresBefore116 = Get-Variable -Name 'nativeFailures' -Scope Script -ErrorAction SilentlyContinue
if ($null -ne $phaseBoundariesBefore116 -or $null -ne $nativeFailuresBefore116) { throw 'Issue 116 fixture expected its phase-boundary collection and native-failures variable to be absent before setup.' }
$phaseBoundariesOriginal116 = [Collections.Generic.List[object]]::new()
[void]$phaseBoundariesOriginal116.Add('issue116-original-reference')
$script:phaseBoundaries = $phaseBoundariesOriginal116
$transactionVariableNames116 = @('serviceData','nativeScript','nativeIntervals','phaseBoundaries','nativeFailures','nativeProcessTreeClosureUnconfirmed','nativeProcessTreeClosureFailure')
$transactionVariables116 = @{}
foreach ($variableName116 in $transactionVariableNames116) {
    $priorVariable116 = Get-Variable -Name $variableName116 -Scope Script -ErrorAction SilentlyContinue
    $variableSnapshot116 = [PSCustomObject]@{Present=($null -ne $priorVariable116);Value=$null}
    if ($null -ne $priorVariable116) { $variableSnapshot116.Value = $priorVariable116.Value }
    $transactionVariables116[$variableName116] = $variableSnapshot116
}
$transactionNames116 = @('Assert-CvrIdleBaseline','Stop-CvrRunnerRuntime','Invoke-CvrInstaller','Restore-CvrCorePairPreimage','Restore-CvrLegacyState','Install-CvrIdleService')
$transactionNames116 += @('Invoke-CvrIdleTransaction','Invoke-NativePhase','Restore-CvrIdleTransaction','Get-CvrIdleCallbackFunctionContext','Invoke-CvrIdleCallback')
foreach ($functionName116 in $transactionNames116) {
    $priorFunction116 = Get-Command -Name $functionName116 -CommandType Function -ErrorAction SilentlyContinue
    if ($priorFunction116) {$transactionFunctions116[$functionName116] = $priorFunction116.ScriptBlock} else {$transactionFunctions116[$functionName116] = $null}
}
$transactionInstallerPath116 = Join-Path $PSScriptRoot 'windows_install_update.ps1'
$transactionHelperPath116 = Join-Path $PSScriptRoot 'windows_idle_transaction.ps1'
$transactionInstallerText116 = [IO.File]::ReadAllText($transactionInstallerPath116,[Text.UTF8Encoding]::new($false,$true))
$transactionHelperText116 = [IO.File]::ReadAllText($transactionHelperPath116,[Text.UTF8Encoding]::new($false,$true))
$transactionInstallerAstTokens116=$null;$transactionInstallerAstErrors116=$null
$transactionInstallerAst116=[System.Management.Automation.Language.Parser]::ParseInput($transactionInstallerText116,[ref]$transactionInstallerAstTokens116,[ref]$transactionInstallerAstErrors116)
$transactionHelperAstTokens116=$null;$transactionHelperAstErrors116=$null
$transactionHelperAst116=[System.Management.Automation.Language.Parser]::ParseInput($transactionHelperText116,[ref]$transactionHelperAstTokens116,[ref]$transactionHelperAstErrors116)
if ($transactionInstallerAstErrors116.Count -gt 0 -or $transactionHelperAstErrors116.Count -gt 0) { throw 'Native transaction sources did not parse for closure-latch fixture.' }
foreach ($functionName116 in @('Invoke-NativePhase','Restore-CvrIdleTransaction')) {
    $functionAst116=$transactionInstallerAst116.Find({param($node)$node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $functionName116},$true)
    if (-not $functionAst116) { throw "Native transaction function is missing: $functionName116" }
    Invoke-Expression $functionAst116.Extent.Text
}
foreach ($functionName116 in @('Get-CvrIdleCallbackFunctionContext','Invoke-CvrIdleCallback','Invoke-CvrIdleTransaction')) {
    $functionAst116 = $transactionHelperAst116.Find({param($node)$node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $functionName116},$true)
    if (-not $functionAst116) { throw "Shared idle transaction callback dependency is missing for closure-latch fixture: $functionName116" }
    Invoke-Expression $functionAst116.Extent.Text
}
function Assert-CvrIdleBaseline { param([bool]$CoreShouldBeRunning) return $true }
function Stop-CvrRunnerRuntime { $transactionBoundary116Counters.stop++ }
function Invoke-CvrInstaller { param([string]$Version,[string[]]$Arguments) $transactionBoundary116Counters.installer++; throw 'unexpected-installer-write' }
function Restore-CvrCorePairPreimage { param($Preimage,[string]$HelperVersion) $transactionBoundary116Counters.coreRestore++; throw 'unexpected-core-write' }
function Restore-CvrLegacyState { param($State) $transactionBoundary116Counters.legacyRestore++; throw 'unexpected-legacy-write' }
function Install-CvrIdleService { param($Version,$InstallDirectory,$ProgramFilesEntry,$CoreEntry,$CoreShouldBeRunning) $transactionBoundary116Counters.serviceInstall++; throw 'unexpected-service-write' }
try {
    if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { throw 'transaction-fixture-temp-unavailable' }
    $transactionBoundary116Root=Join-Path $env:RUNNER_TEMP ('stcvrc-transaction-closure-' + [Guid]::NewGuid().ToString('N'))
    $transactionInstall116=Join-Path $transactionBoundary116Root 'install'
    $transactionServiceCoreDir116=Join-Path $transactionBoundary116Root 'service\cores'
    [void][IO.Directory]::CreateDirectory($transactionInstall116)
    [void][IO.Directory]::CreateDirectory($transactionServiceCoreDir116)
    $syntheticCore116=[Text.Encoding]::ASCII.GetBytes('synthetic-closure-boundary')
    $programCore116=Join-Path $transactionInstall116 'verge-mihomo.exe'
    $serviceCore116=Join-Path $transactionServiceCoreDir116 'verge-mihomo.exe'
    [IO.File]::WriteAllBytes($programCore116,$syntheticCore116)
    [IO.File]::WriteAllBytes($serviceCore116,$syntheticCore116)
    $syntheticCoreSha116=(Get-FileHash -LiteralPath $programCore116 -Algorithm SHA256).Hash.ToLowerInvariant()
    $script:serviceData=Join-Path $transactionBoundary116Root 'service'
    $script:nativeScript={
        param([string]$Phase,[string]$ExpectedProgramFilesCoreSha256,[string]$ExpectedServiceCoreSha256,[string]$RecoveryServiceCorePreimagePath)
        throw (New-CvrNativeProcessException -Role 'fixture-server' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false)
    }
    $script:nativeIntervals=[Collections.Generic.List[object]]::new()
    $script:phaseBoundaries=[Collections.Generic.List[object]]::new()
    $script:nativeFailures=[Collections.Generic.List[string]]::new()
    $script:nativeProcessTreeClosureUnconfirmed=$false
    $script:nativeProcessTreeClosureFailure=$null
    $captureScript116={
        return [PSCustomObject]@{
            coreShouldBeRunning=[bool]$false
            idleObservation=@{CoreShouldBeRunning=[bool]$false}
            installDirectory=$transactionInstall116
            guiSha256='0'*64
            corePair=[PSCustomObject]@{}
            legacyState=[PSCustomObject]@{}
        }
    }.GetNewClosure()
    $actionScript116={
        param($capture)
        Invoke-NativePhase -Phase 'seed' -InstallDirectory $transactionInstall116 -ExpectedProgramFilesCoreSha $syntheticCoreSha116 -ExpectedServiceCoreSha $syntheticCoreSha116
    }.GetNewClosure()
    $restoreScript116={ param($capture) Restore-CvrIdleTransaction -Capture $capture }.GetNewClosure()
    $verifyScript116={ param($capture,$restored) $transactionBoundary116Counters.verify++; return $true }.GetNewClosure()
    $transactionBoundary116Result=Invoke-CvrIdleTransaction -CaptureScript $captureScript116 -ActionScript $actionScript116 -RestoreScript $restoreScript116 -VerifyScript $verifyScript116
    $closureUnconfirmed116=[bool]$script:nativeProcessTreeClosureUnconfirmed
    $closureFailure116=$script:nativeProcessTreeClosureFailure
    $transactionBoundary116Pass=(
        $closureUnconfirmed116 -and
        $closureFailure116 -is [Stcvrc.CvrNativeProcessException] -and
        -not [bool]$closureFailure116.TreeStopped -and
        [string]$closureFailure116.Reason -ceq 'tree-stop-unconfirmed' -and
        -not [string]::IsNullOrWhiteSpace([string]$transactionBoundary116Result.ActionFailure) -and
        -not [string]::IsNullOrWhiteSpace([string]$transactionBoundary116Result.RestoreFailure) -and
        $transactionBoundary116Counters.stop -eq 0 -and $transactionBoundary116Counters.installer -eq 0 -and
        $transactionBoundary116Counters.coreRestore -eq 0 -and $transactionBoundary116Counters.legacyRestore -eq 0 -and
        $transactionBoundary116Counters.serviceInstall -eq 0 -and $transactionBoundary116Counters.verify -eq 0
    )
} catch {
    Write-Host "STCVRC_CASE issue=116 case=transaction-boundary exceptionType=$($_.Exception.GetType().Name) result=RED"
    $transactionBoundary116Pass=$false
} finally {
    if ($transactionBoundary116Root -and [IO.Directory]::Exists($transactionBoundary116Root)) {
        Microsoft.PowerShell.Management\Remove-Item -LiteralPath $transactionBoundary116Root -Recurse -Force -ErrorAction SilentlyContinue
    }
    $transactionFunctionsRestored116=$true
    foreach ($functionName116 in $transactionNames116) {
        $priorFunctionScriptBlock116=$transactionFunctions116[$functionName116]
        try {
            if ($null -ne $priorFunctionScriptBlock116) {
                Set-Item -Path ("Function:\"+$functionName116) -Value $priorFunctionScriptBlock116
            } else {
                Microsoft.PowerShell.Management\Remove-Item -Path ("Function:\"+$functionName116) -ErrorAction SilentlyContinue
            }
            $restoredFunction116=Get-Command -Name $functionName116 -CommandType Function -ErrorAction SilentlyContinue
            if ($null -ne $priorFunctionScriptBlock116) {
                if (-not $restoredFunction116 -or -not [object]::ReferenceEquals($restoredFunction116.ScriptBlock,$priorFunctionScriptBlock116)) {$transactionFunctionsRestored116=$false}
            } elseif ($restoredFunction116) {$transactionFunctionsRestored116=$false}
        } catch {$transactionFunctionsRestored116=$false}
    }
    $transactionVariablesRestored116=$true
    foreach ($variableName116 in $transactionVariableNames116) {
        $priorVariable116=$transactionVariables116[$variableName116]
        try {
            if ($priorVariable116.Present) {
                Set-Variable -Name $variableName116 -Scope Script -Value $priorVariable116.Value
            } else {
                Microsoft.PowerShell.Utility\Remove-Variable -Name $variableName116 -Scope Script -ErrorAction SilentlyContinue
            }
            $restoredVariable116=Get-Variable -Name $variableName116 -Scope Script -ErrorAction SilentlyContinue
            if ($priorVariable116.Present) {
                if (-not $restoredVariable116 -or -not ([object]::ReferenceEquals($restoredVariable116.Value,$priorVariable116.Value) -or [object]::Equals($restoredVariable116.Value,$priorVariable116.Value))) {$transactionVariablesRestored116=$false}
            } elseif ($restoredVariable116) {$transactionVariablesRestored116=$false}
        } catch {$transactionVariablesRestored116=$false}
    }
    try {
        $restoredPhaseBoundaries116 = Get-Variable -Name 'phaseBoundaries' -Scope Script -ErrorAction SilentlyContinue
        if (-not $restoredPhaseBoundaries116 -or -not [object]::ReferenceEquals($restoredPhaseBoundaries116.Value,$phaseBoundariesOriginal116)) { $transactionVariablesRestored116=$false }
        $restoredNativeFailures116 = Get-Variable -Name 'nativeFailures' -Scope Script -ErrorAction SilentlyContinue
        if ($null -eq $nativeFailuresBefore116 -and $restoredNativeFailures116) { $transactionVariablesRestored116=$false }
        Microsoft.PowerShell.Utility\Remove-Variable -Name 'phaseBoundaries' -Scope Script -ErrorAction SilentlyContinue
        if ($null -ne (Get-Variable -Name 'phaseBoundaries' -Scope Script -ErrorAction SilentlyContinue)) { $transactionVariablesRestored116=$false }
    } catch { $transactionVariablesRestored116=$false }
}
Write-Host ("STCVRC_CASE issue=116 case=transaction-boundary typedLatch=$closureUnconfirmed116 noRollbackWrites=$($transactionBoundary116Counters.stop -eq 0 -and $transactionBoundary116Counters.installer -eq 0 -and $transactionBoundary116Counters.coreRestore -eq 0 -and $transactionBoundary116Counters.legacyRestore -eq 0 -and $transactionBoundary116Counters.serviceInstall -eq 0) actionFailure=$([bool]$transactionBoundary116Result.ActionFailure) restoreFailure=$([bool]$transactionBoundary116Result.RestoreFailure) result=$(if($transactionBoundary116Pass){'PASS'}else{'RED'})")
Write-Host ("STCVRC_CASE issue=116 case=transaction-boundary-isolation functionsRestored=$transactionFunctionsRestored116 variablesRestored=$transactionVariablesRestored116 result=$(if($transactionFunctionsRestored116 -and $transactionVariablesRestored116){'PASS'}else{'RED'})")
if (-not $transactionBoundary116Pass) { throw 'Expected behavior RED: unconfirmed native child closure must latch across the idle transaction and suppress restore writes.' }
if (-not ($transactionFunctionsRestored116 -and $transactionVariablesRestored116)) { throw 'Issue 116 fixture did not restore the pre-test functions and script variables before issue 123.' }


# Issue 123: execute the production overlay catch/finalizer and legacy rollback gate with synthetic errors.
$installPath123 = Join-Path $PSScriptRoot 'windows_install_update.ps1'
$installText123 = [IO.File]::ReadAllText($installPath123, [Text.UTF8Encoding]::new($false,$true))
$installTokens123=$null; $installErrors123=$null
$installAst123=[System.Management.Automation.Language.Parser]::ParseInput($installText123,[ref]$installTokens123,[ref]$installErrors123)
if($installErrors123.Count){throw 'Issue 123 overlay source did not parse.'}
$actionAst123=$installAst123.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-CvrOverlayReinstallAction'},$true)
$tryAst123=@($actionAst123.Body.EndBlock.Statements | Where-Object {$_ -is [System.Management.Automation.Language.TryStatementAst]}) | Select-Object -First 1
if(-not $tryAst123 -or $tryAst123.CatchClauses.Count -ne 1 -or -not $tryAst123.Finally){throw 'Issue 123 overlay catch/finally is missing.'}
$legacyPath123=Join-Path $PSScriptRoot 'windows_legacy_state_transaction.ps1'
$legacyText123=[IO.File]::ReadAllText($legacyPath123,[Text.UTF8Encoding]::new($false,$true))
$legacyTokens123=$null;$legacyErrors123=$null
$legacyAst123=[System.Management.Automation.Language.Parser]::ParseInput($legacyText123,[ref]$legacyTokens123,[ref]$legacyErrors123)
if($legacyErrors123.Count){throw 'Issue 123 legacy source did not parse.'}
$functionNames123=@('Invoke-CvrStateTransaction','Test-CvrLegacyTransactionStopUnconfirmed','Get-CvrLegacyState','Get-CvrCorePairPreimage','Stop-CvrRunnerRuntime','Restore-CvrLegacyState','Restore-CvrCorePairPreimage','Stop-CvrNativeJobProcess','Stop-CvrNativeProcessTree','Close-CvrNativeJobProcess')
$priorFunctions123=@{}
foreach($name123 in $functionNames123){
    $priorCommand123=Get-Command -Name $name123 -CommandType Function -ErrorAction SilentlyContinue
    $priorFunctions123[$name123]=[PSCustomObject]@{Present=($null -ne $priorCommand123);ScriptBlock=$null}
    if($priorCommand123){$priorFunctions123[$name123].ScriptBlock=$priorCommand123.ScriptBlock}
}
$priorVars123=@{}
foreach($name123 in @('legacyStateFixture','nativeProcessTreeClosureUnconfirmed','nativeProcessTreeClosureFailure','phaseBoundaries','overlay123','installerNative123','guiNative123','overlayAction123','bodyTyped123','laterTyped123')){$priorVars123[$name123]=Get-Variable $name123 -Scope Script -ErrorAction SilentlyContinue}
try{
    foreach($name123 in @('Invoke-CvrStateTransaction','Test-CvrLegacyTransactionStopUnconfirmed')){
        $node123=$legacyAst123.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name123},$true)
        if(-not $node123){throw "Issue 123 legacy function is missing: $name123"}
        Invoke-Expression $node123.Extent.Text
    }
    $script:legacyStateFixture=$null
    $script:nativeProcessTreeClosureUnconfirmed=$false
    $script:nativeProcessTreeClosureFailure=$null
    $script:phaseBoundaries=[Collections.Generic.List[object]]::new()
    $script:overlay123=[PSCustomObject]@{scenario='';legacyRead=0;coreRead=0;runtimeStop=0;legacyWrite=0;coreWrite=0;installerStop=0;guiStop=0;closed=0}
    $script:installerNative123=[PSCustomObject]@{Completed=$false;Closed=$false}
    $script:guiNative123=[PSCustomObject]@{Closed=$false}
    function Get-CvrLegacyState{$script:overlay123.legacyRead++;return [PSCustomObject]@{files=@();values=@()}}
    function Get-CvrCorePairPreimage{param([string]$InstallDirectory)$script:overlay123.coreRead++;return [PSCustomObject]@{fixture=$true}}
    function Stop-CvrRunnerRuntime{$script:overlay123.runtimeStop++;throw 'unexpected runtime write'}
    function Restore-CvrLegacyState{param([object]$State)$script:overlay123.legacyWrite++;throw 'unexpected legacy restore write'}
    function Restore-CvrCorePairPreimage{param([object]$Preimage,[string]$HelperVersion)$script:overlay123.coreWrite++;throw 'unexpected core restore write'}
    function Stop-CvrNativeJobProcess{param([object]$NativeProcess)$script:overlay123.installerStop++;if($script:overlay123.scenario -ceq 'later-typed-and-ordinary'){throw $script:laterTyped123};return [PSCustomObject]@{TreeStopped=$true}}
    function Stop-CvrNativeProcessTree{param([object]$NativeProcess,[int]$GraceWaitMilliseconds)$script:overlay123.guiStop++;throw [IO.IOException]::new('synthetic GUI cleanup error')}
    function Close-CvrNativeJobProcess{param([object]$NativeProcess)$script:overlay123.closed++;$NativeProcess.Closed=$true}
    $catchText123='catch '+$tryAst123.CatchClauses[0].Body.Extent.Text
    $finallyText123='finally '+$tryAst123.Finally.Extent.Text
    $newline123=[Environment]::NewLine
    $script:overlayAction123=[ScriptBlock]::Create(
        '$installerNative = $script:installerNative123'+$newline123+
        '$guiNative = $script:guiNative123'+$newline123+
        '$gui = $null; $installerWatch = [Diagnostics.Stopwatch]::StartNew()'+$newline123+
        '$overlayInterval = $null; $started = [DateTime]::UtcNow'+$newline123+
        '$treeCleanupFailure = $null; $otherCleanupFailure = $null'+$newline123+
        'try { throw $script:bodyTyped123 } '+$catchText123+' '+$finallyText123
    )
    $all123=$true
    foreach($scenario123 in @('later-typed-and-ordinary','later-ordinary-only')){
        $script:overlay123.scenario=$scenario123
        foreach($key123 in @('legacyRead','coreRead','runtimeStop','legacyWrite','coreWrite','installerStop','guiStop','closed')){$script:overlay123.$key123=0}
        $script:nativeProcessTreeClosureUnconfirmed=$false;$script:nativeProcessTreeClosureFailure=$null
        $script:installerNative123.Completed=$false;$script:installerNative123.Closed=$false;$script:guiNative123.Closed=$false
        $script:bodyTyped123=New-CvrNativeProcessException -Role 'installer-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $true -ElapsedMilliseconds 17
        $script:laterTyped123=New-CvrNativeProcessException -Role 'installer-2.5.10' -Reason 'tree-stop-unconfirmed' -TreeStopped $false -TimedOut $false -ElapsedMilliseconds 19
        $caught123=$null
        try{Invoke-CvrStateTransaction -Phase 'synthetic overlay' -HelperVersion '2.5.10' -InstallDirectory (Join-Path $env:RUNNER_TEMP 'synthetic') -PreserveCorePair -Action {& $script:overlayAction123}}catch{$caught123=$_.Exception}
        $firstPreserved123=[object]::ReferenceEquals($caught123,$script:bodyTyped123)
        $bothClosed123=($script:overlay123.installerStop -eq 1 -and $script:overlay123.guiStop -eq 1 -and $script:overlay123.closed -eq 2)
        $noWrites123=($script:overlay123.runtimeStop -eq 0 -and $script:overlay123.legacyWrite -eq 0 -and $script:overlay123.coreWrite -eq 0)
        $casePass123=($firstPreserved123 -and $caught123 -is [Stcvrc.CvrNativeProcessException] -and -not [bool]$caught123.TreeStopped -and $script:nativeProcessTreeClosureUnconfirmed -and [object]::ReferenceEquals($script:nativeProcessTreeClosureFailure,$script:bodyTyped123) -and $bothClosed123 -and $noWrites123 -and $script:overlay123.legacyRead -eq 1 -and $script:overlay123.coreRead -eq 1)
        Write-Host ("STCVRC_CASE issue=123 scenario=$scenario123 originalTypedPreserved=$firstPreserved123 bothHandlesAttempted=$bothClosed123 noDependentWrites=$noWrites123 result=$(if($casePass123){'PASS'}else{'RED'})")
        if(-not $casePass123){$all123=$false}
    }
}catch{$all123=$false;Write-Host "STCVRC_CASE issue=123 scenario=fixture exceptionType=$($_.Exception.GetType().Name) result=RED"}finally{
    $restoreMissing123=0;$restoreStale123=0;$restoreUnexpected123=0
    foreach($name123 in $functionNames123){
        $prior123=$priorFunctions123[$name123]
        try{
            if($prior123.Present){Set-Item -Path ("Function:"+[char]92+$name123) -Value $prior123.ScriptBlock}
            else{Microsoft.PowerShell.Management\Remove-Item -Path ("Function:"+[char]92+$name123) -ErrorAction SilentlyContinue}
        }catch{$restoreStale123++}
        $restored123=Get-Command -Name $name123 -CommandType Function -ErrorAction SilentlyContinue
        if($prior123.Present){if(-not $restored123){$restoreMissing123++}elseif(-not [object]::ReferenceEquals($restored123.ScriptBlock,$prior123.ScriptBlock)){$restoreStale123++}}
        elseif($restored123){$restoreUnexpected123++}
    }
    $functionsRestored123=($restoreMissing123 -eq 0 -and $restoreStale123 -eq 0 -and $restoreUnexpected123 -eq 0)
    Write-Host ("STCVRC_CASE issue=123 scenario=function-scope-restore missing=$restoreMissing123 stale=$restoreStale123 unexpected=$restoreUnexpected123 result=$(if($functionsRestored123){'PASS'}else{'RED'})")
    if(-not $functionsRestored123){$all123=$false}
    foreach($name123 in $priorVars123.Keys){if($priorVars123[$name123]){Set-Variable -Scope Script -Name $name123 -Value $priorVars123[$name123].Value -Force}else{Remove-Variable -Scope Script -Name $name123 -ErrorAction SilentlyContinue}}
}
if(-not $all123){throw 'Expected behavior RED: overlay finalizer must preserve the first typed closure failure and suppress rollback writes.'}


# Issues 125/126: keep mandatory argv, allow the real empty GUI vector, and separate phase deadline from per-operation policy.
$issue125126Failures = [Collections.Generic.List[string]]::new()
$startArgumentMetadata125 = (Get-Command -Name Start-CvrNativeJobProcess -CommandType Function -ErrorAction Stop).Parameters['ArgumentList']
$argumentStillMandatory125 = @($startArgumentMetadata125.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count -gt 0
$emptyCollectionAllowed125 = @($startArgumentMetadata125.Attributes | Where-Object { $_ -is [System.Management.Automation.AllowEmptyCollectionAttribute] }).Count -gt 0
$whoamiPath125 = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\whoami.exe'))
$whoamiSha125 = (Get-FileHash -LiteralPath $whoamiPath125 -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
$powerShellPath125 = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
$powerShellSha125 = (Get-FileHash -LiteralPath $powerShellPath125 -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
$fixtureSystem32_125 = [IO.Path]::GetDirectoryName($whoamiPath125)

# Empty argv is the actual bounded Start -> Complete path used by GUI phases.
$emptyWatch125 = [Diagnostics.Stopwatch]::StartNew()
$emptyNative125 = $null
$emptyResult125 = $null
$emptySnapshot125 = $null
$emptyError125 = $null
$emptyExceptionType125 = 'none'
$emptyCleanupExceptionType125 = 'none'
$emptyCleanup125 = $true
try {
    $emptyNative125 = Start-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $whoamiPath125 -ExpectedSha256 $whoamiSha125 -ArgumentList ([string[]]@()) -WorkingDirectory $fixtureSystem32_125 -DeadlineWatch $emptyWatch125 -DeadlineMilliseconds 600000 -CleanupTimeoutMilliseconds 3000
    $emptyResult125 = Complete-CvrNativeJobProcess -NativeProcess $emptyNative125 -OperationTimeoutMilliseconds 15000
    $emptySnapshot125 = Get-CvrNativeJobProcessSnapshot -NativeProcess $emptyNative125
} catch { $emptyError125 = $_.Exception; $emptyExceptionType125 = $_.Exception.GetType().Name }
finally {
    if ($emptyNative125) {
        if (-not $emptyNative125.Completed) {
            try { $cleanup125 = Stop-CvrNativeJobProcess -NativeProcess $emptyNative125; if (-not $cleanup125.TreeStopped) { $emptyCleanup125 = $false; $emptyCleanupExceptionType125 = 'tree-unconfirmed' } }
            catch { $emptyCleanup125 = $false; $emptyCleanupExceptionType125 = $_.Exception.GetType().Name }
        }
        try { Close-CvrNativeJobProcess -NativeProcess $emptyNative125 } catch { $emptyCleanup125 = $false; $emptyCleanupExceptionType125 = $_.Exception.GetType().Name }
    }
    $emptyWatch125.Stop()
}
$emptyCompleted125 = (
    $null -eq $emptyError125 -and $emptyResult125 -and $emptySnapshot125 -and
    [bool]$emptyResult125.TreeStopped -and [bool]$emptyResult125.RootExited -and
    [uint64]$emptyResult125.ActiveProcesses -eq 0 -and [bool]$emptyResult125.HasExitCode -and [int]$emptyResult125.ExitCode -eq 0 -and
    [string]$emptyResult125.FailureReason -ceq 'none' -and
    [bool]$emptySnapshot125.TreeStopped -and [bool]$emptySnapshot125.RootExited -and [uint64]$emptySnapshot125.ActiveProcesses -eq 0 -and
    $argumentStillMandatory125 -and $emptyCollectionAllowed125 -and $emptyCleanup125
)
Write-Host "STCVRC_CASE issue=125 case=empty-argument-vector mandatory=$argumentStillMandatory125 allowEmpty=$emptyCollectionAllowed125 treeStopped=$([bool]($emptyResult125 -and $emptyResult125.TreeStopped)) rootExited=$([bool]($emptyResult125 -and $emptyResult125.RootExited)) activeZero=$([bool]($emptySnapshot125 -and [uint64]$emptySnapshot125.ActiveProcesses -eq 0)) cleanup=$emptyCleanup125 exceptionType=$emptyExceptionType125 cleanupExceptionType=$emptyCleanupExceptionType125 result=$(if($emptyCompleted125){'PASS'}else{'RED'})"
if (-not $emptyCompleted125) { $issue125126Failures.Add('empty-argument-vector') }

# Missing/incorrect executable identity still rejects before the launch marker.
$wrongHashWatch125 = [Diagnostics.Stopwatch]::StartNew()
$wrongHashOutput125 = @()
$wrongHashError125 = $null
try {
    $wrongHashOutput125 = @(Start-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $whoamiPath125 -ExpectedSha256 ('0' * 64) -ArgumentList ([string[]]@()) -WorkingDirectory $fixtureSystem32_125 -DeadlineWatch $wrongHashWatch125 -DeadlineMilliseconds 600000 -CleanupTimeoutMilliseconds 3000 6>&1)
} catch { $wrongHashError125 = $_.Exception }
finally { $wrongHashWatch125.Stop() }
$wrongHashStartMarkers125 = @($wrongHashOutput125 | Where-Object { $_ -is [System.Management.Automation.InformationRecord] -and [string]$_.MessageData -like 'STCVRC_NATIVE_PROCESS role=fixture-helper stage=start*' }).Count
$wrongHashRejected125 = (
    $wrongHashError125 -is [Stcvrc.CvrNativeProcessException] -and
    [string]$wrongHashError125.Reason -ceq 'identity-mismatch' -and
    [bool]$wrongHashError125.TreeStopped -and -not [bool]$wrongHashError125.TimedOut -and
    $wrongHashStartMarkers125 -eq 0
)
Write-Host "STCVRC_CASE issue=125 case=wrong-hash rejected=$wrongHashRejected125 exceptionType=$(if($wrongHashError125){$wrongHashError125.GetType().Name}else{'none'}) launchMarkerCount=$wrongHashStartMarkers125 result=$(if($wrongHashRejected125){'PASS'}else{'RED'})"
if (-not $wrongHashRejected125) { $issue125126Failures.Add('wrong-hash') }

# A 600 s phase remains valid while the real Complete call enforces its 1.2 s operation cap.
$phaseWatch126 = [Diagnostics.Stopwatch]::StartNew()
$script:nativeWaitTimedOut = $false
$phaseError126 = $null
$phaseElapsed126 = 0L
try {
    $null = Invoke-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $powerShellPath125 -ExpectedSha256 $powerShellSha125 -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60') -WorkingDirectory $fixtureSystem32_125 -OperationTimeoutMilliseconds 1200 -CleanupTimeoutMilliseconds 3000 -DeadlineWatch $phaseWatch126 -DeadlineMilliseconds 600000
} catch { $phaseError126 = $_.Exception }
finally { $phaseElapsed126 = [long]$phaseWatch126.ElapsedMilliseconds; $phaseWatch126.Stop() }
$phaseTimeout126 = (
    $phaseError126 -is [Stcvrc.CvrNativeProcessException] -and
    [string]$phaseError126.Reason -ceq 'operation-timeout' -and
    [bool]$phaseError126.TreeStopped -and [bool]$phaseError126.TimedOut -and
    $script:nativeWaitTimedOut -and $phaseElapsed126 -ge 700 -and $phaseElapsed126 -le 12000
)
Write-Host "STCVRC_CASE issue=126 case=long-phase operationTimeout=true phaseDeadlineMs=600000 timedOut=$([bool]($phaseError126 -and $phaseError126.TimedOut)) treeStopped=$([bool]($phaseError126 -and $phaseError126.TreeStopped)) exceptionType=$(if($phaseError126){$phaseError126.GetType().Name}else{'none'}) elapsedMs=$phaseElapsed126 result=$(if($phaseTimeout126){'PASS'}else{'RED'})"
if (-not $phaseTimeout126) { $issue125126Failures.Add('long-phase-cap') }

# Tighten only the fixture's absolute deadline after a contained child is running; Complete must use the same Stopwatch and remaining budget.
$nearWatch126 = [Diagnostics.Stopwatch]::StartNew()
$nearNative126 = $null
$nearError126 = $null
$nearExceptionType126 = 'none'
$nearCleanupExceptionType126 = 'none'
$nearCleanup126 = $true
$nearRemaining126 = -1
$nearSameWatch126 = $false
$script:nativeWaitTimedOut = $false
$nearElapsed126 = 0L
try {
    $nearNative126 = Start-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $powerShellPath125 -ExpectedSha256 $powerShellSha125 -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60') -WorkingDirectory $fixtureSystem32_125 -DeadlineWatch $nearWatch126 -DeadlineMilliseconds 600000 -CleanupTimeoutMilliseconds 3000
    $nearNative126.DeadlineMilliseconds = [int][Math]::Ceiling($nearWatch126.Elapsed.TotalMilliseconds) + 1400
    $nearSameWatch126 = [object]::ReferenceEquals($nearNative126.DeadlineWatch,$nearWatch126)
    $nearRemaining126 = Get-CvrNativeRemainingMilliseconds -DeadlineWatch $nearWatch126 -DeadlineMilliseconds $nearNative126.DeadlineMilliseconds -PolicyMilliseconds 120000
    try { $null = Complete-CvrNativeJobProcess -NativeProcess $nearNative126 -OperationTimeoutMilliseconds 120000 }
    catch { $nearError126 = $_.Exception; $nearExceptionType126 = $_.Exception.GetType().Name }
} catch { if (-not $nearError126) { $nearError126 = $_.Exception; $nearExceptionType126 = $_.Exception.GetType().Name } }
finally {
    if ($nearNative126) {
        if (-not $nearNative126.Completed) {
            try { $nearCleanupResult126 = Stop-CvrNativeJobProcess -NativeProcess $nearNative126; if (-not $nearCleanupResult126.TreeStopped) { $nearCleanup126 = $false; $nearCleanupExceptionType126 = 'tree-unconfirmed' } }
            catch { $nearCleanup126 = $false; $nearCleanupExceptionType126 = $_.Exception.GetType().Name }
        }
        try { Close-CvrNativeJobProcess -NativeProcess $nearNative126 } catch { $nearCleanup126 = $false; $nearCleanupExceptionType126 = $_.Exception.GetType().Name }
    }
    $nearElapsed126 = [long]$nearWatch126.ElapsedMilliseconds
    $nearWatch126.Stop()
}
$nearTimeout126 = (
    $nearError126 -is [Stcvrc.CvrNativeProcessException] -and
    [string]$nearError126.Reason -ceq 'operation-timeout' -and
    [bool]$nearError126.TreeStopped -and [bool]$nearError126.TimedOut -and
    $script:nativeWaitTimedOut -and $nearSameWatch126 -and
    $nearRemaining126 -ge 1000 -and $nearRemaining126 -le 1400 -and
    $nearElapsed126 -le 12000 -and $nearCleanup126
)
Write-Host "STCVRC_CASE issue=126 case=near-expiry sameStopwatch=$nearSameWatch126 remainingMs=$nearRemaining126 timedOut=$([bool]($nearError126 -and $nearError126.TimedOut)) treeStopped=$([bool]($nearError126 -and $nearError126.TreeStopped)) exceptionType=$nearExceptionType126 cleanupExceptionType=$nearCleanupExceptionType126 elapsedMs=$nearElapsed126 cleanup=$nearCleanup126 result=$(if($nearTimeout126){'PASS'}else{'RED'})"
if (-not $nearTimeout126) { $issue125126Failures.Add('near-expiry') }

# An expired absolute deadline refuses before identity work or process launch.
$expiredWatch126 = [Diagnostics.Stopwatch]::StartNew()
Start-Sleep -Milliseconds 30
$expiredOutput126 = @()
$expiredError126 = $null
try {
    $expiredOutput126 = @(Start-CvrNativeJobProcess -Role 'fixture-helper' -FilePath $powerShellPath125 -ExpectedSha256 $powerShellSha125 -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60') -WorkingDirectory $fixtureSystem32_125 -DeadlineWatch $expiredWatch126 -DeadlineMilliseconds 1 -CleanupTimeoutMilliseconds 3000 6>&1)
} catch { $expiredError126 = $_.Exception }
finally { $expiredWatch126.Stop() }
$expiredMarkers126 = @($expiredOutput126 | Where-Object { $_ -is [System.Management.Automation.InformationRecord] -and [string]$_.MessageData -like 'STCVRC_NATIVE_PROCESS role=fixture-helper stage=start*' }).Count
$expiredBeforeLaunch126 = (
    $expiredError126 -is [Stcvrc.CvrNativeProcessException] -and
    [string]$expiredError126.Reason -ceq 'deadline-expired' -and
    [bool]$expiredError126.TreeStopped -and [bool]$expiredError126.TimedOut -and
    $expiredMarkers126 -eq 0
)
Write-Host "STCVRC_CASE issue=126 case=expired-before-launch refused=$expiredBeforeLaunch126 exceptionType=$(if($expiredError126){$expiredError126.GetType().Name}else{'none'}) launchMarkerCount=$expiredMarkers126 result=$(if($expiredBeforeLaunch126){'PASS'}else{'RED'})"
if (-not $expiredBeforeLaunch126) { $issue125126Failures.Add('expired-before-launch') }

# Hidden host exercises must not acquire a console-host child in their job.
$detachedWatch = [Diagnostics.Stopwatch]::StartNew()
$detachedNative = $null
$detachedSingle = $false
$detachedCleanup = $false
try {
    $detachedNative = Start-CvrNativeJobProcess -Role 'fixture-helper' -DetachedConsole -FilePath $powerShellPath125 -ExpectedSha256 $powerShellSha125 -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60') -WorkingDirectory $fixtureSystem32_125 -DeadlineWatch $detachedWatch -DeadlineMilliseconds 600000 -CleanupTimeoutMilliseconds 3000
    $detachedSingle = $true
    for ($sample = 0; $sample -lt 4; $sample++) {
        Start-Sleep -Milliseconds 250
        $snapshot = Get-CvrNativeJobProcessIdSnapshot -NativeProcess $detachedNative
        if (-not $snapshot.Complete -or -not $snapshot.Stable -or $snapshot.RootExited -or
            @($snapshot.ProcessIds).Count -ne 1 -or [uint32]$snapshot.ProcessIds[0] -ne [uint32]$snapshot.RootProcessId) {
            $detachedSingle = $false
            break
        }
    }
} finally {
    if ($detachedNative) {
        try { $detachedCleanup = [bool](Stop-CvrNativeJobProcess -NativeProcess $detachedNative).TreeStopped }
        finally { Close-CvrNativeJobProcess -NativeProcess $detachedNative }
    }
    $detachedWatch.Stop()
}
Write-Host "STCVRC_CASE issue=135 case=detached-console-job single=$detachedSingle cleanup=$detachedCleanup"
if (-not $detachedSingle -or -not $detachedCleanup) { $issue125126Failures.Add('detached-console-job') }

$terminationDiagnostic = @(& {
    Test-CvrNativeTerminationRequest -Result ([PSCustomObject]@{ Outcome='sensitive-fixture-value'; ErrorCode='sensitive-fixture-value' })
} 6>&1)
if ($terminationDiagnostic.Count -ne 2 -or [string]$terminationDiagnostic[0] -cne 'STCVRC_NATIVE_TERMINATION outcome=other errorCode=other' -or
    $terminationDiagnostic[1] -isnot [bool] -or [bool]$terminationDiagnostic[1]) {
    throw 'native-termination-diagnostic-redaction'
}
Write-Host 'STCVRC_CASE issue=124 case=termination-diagnostic-redacted result=PASS'

if ($issue125126Failures.Count) { throw 'Expected behavior RED: native empty arguments or separated phase/operation deadlines remain incomplete.' }
Write-Host 'Native empty-argument launch and phase/operation deadline boundaries passed.'

Write-Host 'Native CDP deadlines, process cleanup state, and sanitized phase diagnostics passed.'
