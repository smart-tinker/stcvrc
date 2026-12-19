from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CI = (HERE / 'ci.sh').read_text()
WORKFLOW = (ROOT / '.github/workflows/stcvrc-network-lab.yml').read_text()


class ContractTests(unittest.TestCase):
    def test_exact_product_and_toolchain_pins_and_common_build_flags(self):
        for token in (
            'readonly UPSTREAM_TAG=v1.19.35',
            'readonly UPSTREAM_SHA=af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0',
            'readonly STCVRC_SHA=05feeeb440195ba33f499389aaa6229ed455a769',
            'readonly GO_SHA256=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5',
            'BUILD_FLAGS=(-p=2 -mod=readonly -tags=with_gvisor -trimpath -buildvcs=false)',
        ):
            self.assertIn(token, CI)
        self.assertIn('go build', CI)
        self.assertIn('BUILD_FLAGS[@]', CI)
        self.assertNotIn('URLTest', CI)

    def test_requested_cases_run_once_for_both_sources(self):
        self.assertIn('for variant in upstream stcvrc; do', CI)
        self.assertIn('for scenario in idle idle-local idle-lzo rekey; do', CI)
        self.assertIn('TestCompareInitialHandshakeRetriesDeferredPush', CI)

    def test_comparison_is_one_branch_only_step_in_linux_lab(self):
        self.assertEqual(WORKFLOW.count('runs-on:'), 1)
        self.assertIn("if: github.event.pull_request.head.ref == 'codex/issue-10-mihomo-11935-openvpn-compare'", WORKFLOW)
        self.assertIn('HEAD_REPOSITORY:', WORKFLOW)
        self.assertIn('head.repo.full_name }}', WORKFLOW)
        self.assertIn('if [[ "$HEAD_REPOSITORY" != "$GITHUB_REPOSITORY" ]]', WORKFLOW)
        self.assertNotIn('github.event.pull_request.head.repo.full_name == github.repository', WORKFLOW)
        self.assertNotIn('actions/cache@', WORKFLOW)
        self.assertNotIn('actions/upload-artifact', WORKFLOW)


if __name__ == '__main__':
    unittest.main()
