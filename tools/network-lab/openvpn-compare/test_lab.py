import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lab import assess

ROOT = Path(__file__).resolve().parent
REPORT = ROOT / 'report.py'
VARIANTS = ('upstream', 'stcvrc')
SCENARIOS = ('idle', 'idle-local', 'idle-lzo', 'rekey')
PUSH_TEST = 'TestCompareInitialHandshakeRetriesDeferredPush'
PUSH_CASES = ('silent', 'auth-pending', 'continuation')


class EvidenceTests(unittest.TestCase):
    def test_idle_requires_baseline_blocked_direct_path_and_resume(self):
        good = dict(baseline=True, direct_blocked=True, live=True,
                    resumed=True, inactivity=0)
        self.assertEqual(assess('idle', good), 'PASS')
        self.assertEqual(assess('idle-local', good), 'PASS')
        self.assertEqual(assess('idle-lzo', good), 'PASS')
        self.assertEqual(assess('idle', dict(good, direct_blocked=False)), 'INVALID')
        self.assertEqual(assess('idle', dict(good, resumed=False)), 'FAIL')

    def test_rekey_requires_full_ordered_stream_and_two_epochs(self):
        good = dict(baseline=True, direct_blocked=True, samples=100, expected=100,
                    rekeys=2, epochs=2, post_epoch_samples=20, inactivity=0, live=True)
        self.assertEqual(assess('rekey', good), 'PASS')
        for field, value in [('samples', 99), ('rekeys', 0), ('epochs', 0),
                             ('post_epoch_samples', 0), ('live', False)]:
            self.assertEqual(assess('rekey', dict(good, **{field: value})), 'FAIL')
        self.assertEqual(assess('rekey', dict(good, baseline=False)), 'INVALID')


class ReportTests(unittest.TestCase):
    def write_valid_inputs(self, root):
        for variant in VARIANTS:
            binary = ('a' if variant == 'upstream' else 'b') * 64
            source = ('af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0' if variant == 'upstream'
                      else '05feeeb440195ba33f499389aaa6229ed455a769')
            (root / f'{variant}-source.sha').write_text(source)
            (root / f'{variant}-binary.sha256').write_text(f'{binary}  {variant}-core')
            for scenario in SCENARIOS:
                verdict = 'FAIL' if variant == 'upstream' and scenario == 'idle-lzo' else 'PASS'
                data = dict(scenario=scenario, baseline=True, direct_blocked=True,
                            core_sha256=binary, verdict=verdict, inactivity=0, live=True,
                            resumed=True, rekeys=2, epochs=2,
                            post_epoch_samples=20, samples=200, expected=200)
                (root / f'{variant}-{scenario}.json').write_text(json.dumps(data))
                (root / f'{variant}-{scenario}.status').write_text('0')
            events = []
            for case in PUSH_CASES:
                events.append(dict(Action='run', Test=f'{PUSH_TEST}/{case}'))
                events.append(dict(Action='pass', Test=f'{PUSH_TEST}/{case}'))
            events.append(dict(Action='pass', Test=PUSH_TEST))
            events.append(dict(Action='pass', Package='github.com/metacubex/mihomo/transport/openvpn'))
            if variant == 'upstream':
                for case in ('silent', 'auth-pending'):
                    events.insert(-2, dict(Action='output', Test=f'{PUSH_TEST}/{case}',
                                            Output=f'OPENVPN_COMPARE_BEHAVIOR_FAIL case={case}: no retry\n'))
                for event in events:
                    if event.get('Test') in (f'{PUSH_TEST}/silent', f'{PUSH_TEST}/auth-pending'):
                        if event.get('Action') == 'pass':
                            event['Action'] = 'fail'
                    elif event.get('Test') == PUSH_TEST and event.get('Action') == 'pass':
                        event['Action'] = 'fail'
                    elif event.get('Package') and event.get('Action') == 'pass':
                        event['Action'] = 'fail'
                (root / f'{variant}-push.status').write_text('1')
            else:
                (root / f'{variant}-push.status').write_text('0')
            (root / f'{variant}-push.jsonl').write_text(
                '\n'.join(json.dumps(event) for event in events) + '\n')
        (root / 'go-version').write_text('go version go1.26.10 linux/amd64')
        (root / 'openvpn-version').write_text('OpenVPN 2.6.19')
        (root / 'server-dependencies').write_text('openvpn 2.6.19\nopenssl 3\niproute2 6')

    def run_report(self, root):
        return subprocess.run([sys.executable, str(REPORT), str(root)],
                              text=True, capture_output=True)

    def test_behavior_failures_remain_observations_and_complete_report_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_valid_inputs(root)
            result = self.run_report(root)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('| idle-lzo | FAIL ', result.stdout)
            self.assertIn('| Deferred PUSH_REQUEST (test TLS server) | FAIL ', result.stdout)
            self.assertIn('silent=fail, auth-pending=fail, continuation=pass', result.stdout)

    def test_missing_push_case_or_binary_mismatch_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_valid_inputs(root)
            path = root / 'upstream-push.jsonl'
            path.write_text('\n'.join(
                line for line in path.read_text().splitlines()
                if f'{PUSH_TEST}/continuation' not in line) + '\n')
            result = self.run_report(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn('INVALID (silent=fail, auth-pending=fail, continuation=missing)', result.stdout)
            (root / 'stcvrc-idle.json').write_text(
                json.dumps(dict(scenario='idle', baseline=True, direct_blocked=True,
                                core_sha256='wrong', verdict='PASS')))
            result = self.run_report(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn('idle | INVALID', result.stdout)


if __name__ == '__main__':
    unittest.main()
