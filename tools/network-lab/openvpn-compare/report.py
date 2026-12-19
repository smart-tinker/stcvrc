import json
from pathlib import Path
import re
import sys

ROOT = Path(sys.argv[1])
SOURCES = {
    'upstream': ('af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0', 'Mihomo v1.19.35'),
    'stcvrc': ('05feeeb440195ba33f499389aaa6229ed455a769', 'STCVRC main'),
}
SCENARIOS = ('idle', 'idle-local', 'idle-lzo', 'rekey')
PUSH_TEST = 'TestCompareInitialHandshakeRetriesDeferredPush'
PUSH_CASES = ('silent', 'auth-pending', 'continuation')


def read_text(path):
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return None


def runtime_result(variant, scenario, expected_binary):
    try:
        data = json.loads((ROOT / f'{variant}-{scenario}.json').read_text())
    except (OSError, json.JSONDecodeError):
        return 'INVALID', {}
    common = (data.get('scenario') == scenario and
              data.get('baseline') is True and data.get('direct_blocked') is True and
              isinstance(data.get('live'), bool) and
              isinstance(data.get('inactivity'), int) and
              data.get('core_sha256') == expected_binary and
              data.get('verdict') in ('PASS', 'FAIL'))
    if scenario.startswith('idle'):
        complete = isinstance(data.get('resumed'), bool)
    else:
        complete = (data.get('expected') == 200 and
                    all(isinstance(data.get(field), int) for field in
                        ('samples', 'rekeys', 'epochs', 'post_epoch_samples')))
    valid = common and complete
    return (data['verdict'] if valid else 'INVALID'), data
def push_result(variant):
    try:
        events = [json.loads(line) for line in
                  (ROOT / f'{variant}-push.jsonl').read_text().splitlines() if line]
        status = int((ROOT / f'{variant}-push.status').read_text().strip())
    except (OSError, ValueError, json.JSONDecodeError):
        return 'INVALID', {}
    terminal = {}
    markers = set()
    parent_terminal = None
    package_terminal = None
    for event in events:
        name = event.get('Test')
        action = event.get('Action')
        if name == PUSH_TEST and action in ('pass', 'fail'):
            parent_terminal = action
        elif name and name.startswith(PUSH_TEST + '/') and action in ('pass', 'fail'):
            terminal[name[len(PUSH_TEST) + 1:]] = action
        output = event.get('Output', '')
        if event.get('Action') == 'output':
            for case in PUSH_CASES:
                if f'OPENVPN_COMPARE_BEHAVIOR_FAIL case={case}:' in output:
                    markers.add(case)
        if not name and event.get('Package') and action in ('pass', 'fail'):
            package_terminal = action
    if (set(terminal) != set(PUSH_CASES) or parent_terminal is None or
            package_terminal is None or status not in (0, 1)):
        return 'INVALID', terminal
    failed = {case for case, action in terminal.items() if action == 'fail'}
    if failed:
        valid_behavioral_failure = (
            failed == markers and parent_terminal == 'fail' and
            package_terminal == 'fail' and status == 1
        )
        return ('FAIL' if valid_behavioral_failure else 'INVALID'), terminal
    passed = (not markers and parent_terminal == 'pass' and
              package_terminal == 'pass' and status == 0)
    return ('PASS' if passed else 'INVALID'), terminal


def detail(scenario, data):
    if scenario.startswith('idle'):
        return f"inactivity={data.get('inactivity', 'n/a')}; resumed={data.get('resumed', 'n/a')}"
    return (f"rekeys={data.get('rekeys', 'n/a')}; epochs={data.get('epochs', 'n/a')}; "
            f"post-epoch={data.get('post_epoch_samples', 'n/a')}; "
            f"samples={data.get('samples', 'n/a')}/{data.get('expected', 'n/a')}")


invalid = False
print('## Fresh-source OpenVPN product comparison')
print()
go_version = read_text(ROOT / 'go-version')
openvpn_version = read_text(ROOT / 'openvpn-version')
server_dependencies = read_text(ROOT / 'server-dependencies')
if go_version != 'go version go1.26.10 linux/amd64' or not openvpn_version or not server_dependencies:
    invalid = True
print(f"Go: {go_version or 'INVALID'}")
print(f"OpenVPN: {openvpn_version or 'INVALID'}")
print('Server packages: ' + (server_dependencies or 'INVALID').replace('\n', '; '))
print()
binary_sha = {}
metadata_ok = {}
for variant, (expected_source, label) in SOURCES.items():
    source = read_text(ROOT / f'{variant}-source.sha')
    digest_line = read_text(ROOT / f'{variant}-binary.sha256')
    match = re.fullmatch(r'([0-9a-f]{64})  .+', digest_line or '')
    binary_sha[variant] = match.group(1) if match else None
    metadata_ok[variant] = source == expected_source and binary_sha[variant] is not None
    if not metadata_ok[variant]:
        invalid = True
    print(f"{label} source: {source or 'INVALID'}")
    print(f"{label} fresh Linux/amd64 SHA256: {binary_sha[variant] or 'INVALID'}")
print()
print('| Scenario | Mihomo v1.19.35 | STCVRC main |')
print('|---|---|---|')
for scenario in SCENARIOS:
    cells = []
    for variant in SOURCES:
        verdict, data = runtime_result(variant, scenario, binary_sha[variant])
        if not metadata_ok[variant] or verdict == 'INVALID':
            verdict = 'INVALID'
            invalid = True
        cells.append(f'{verdict} ({detail(scenario, data)})')
    print(f'| {scenario} | {cells[0]} | {cells[1]} |')

push_cells = []
for variant in SOURCES:
    verdict, cases = push_result(variant)
    if not metadata_ok[variant] or verdict == 'INVALID':
        verdict = 'INVALID'
        invalid = True
    case_detail = ', '.join(f'{case}={cases.get(case, "missing")}' for case in PUSH_CASES)
    push_cells.append(f'{verdict} ({case_detail})')
print(f'| Deferred PUSH_REQUEST (test TLS server) | {push_cells[0]} | {push_cells[1]} |')
print()
print('PASS/FAIL are observed behavior. INVALID means setup, source/build identity, or evidence was incomplete. '
      'No scenario is retried. This does not measure server-loss recovery, real-server deferred authentication, '
      'URLTest, Windows/TUN, corporate services, or user acceptance.')
raise SystemExit(1 if invalid else 0)
