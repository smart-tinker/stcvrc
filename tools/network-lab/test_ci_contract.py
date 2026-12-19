import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKFLOW = (ROOT / ".github/workflows/stcvrc-network-lab.yml").read_text()
WORKFLOWS = {
    path.name: path.read_text(encoding="utf-8")
    for path in (ROOT / ".github/workflows").glob("*.y*ml")
}
SCRIPT = (HERE / "ci.sh").read_text()
COMPARE_SCRIPT = (HERE / "openvpn-compare" / "ci.sh").read_text(encoding="utf-8")
COMPARE_PUSH_TEST = (HERE / "openvpn-compare" / "push_retry_test.go").read_text(encoding="utf-8")
MIHOMO_ADAPTER = (HERE / "openvpn-compare" / "mihomo_adapter_test.go").read_text(encoding="utf-8")
STCVRC_ADAPTER = (HERE / "openvpn-compare" / "stcvrc_adapter_test.go").read_text(encoding="utf-8")
WINDOWS = (HERE / "windows.py").read_text(encoding="utf-8")
SS_TESTS = (ROOT / "test/ss_test.go").read_text()
CLASH_TESTS = (ROOT / "test/clash_test.go").read_text()
HYSTERIA_TESTS = (ROOT / "test/hysteria_test.go").read_text()
SINGBOX_CONFIG_PATH = ROOT / "test/config/sing-box-shadowsocks.json"
SINGBOX_CONFIG = SINGBOX_CONFIG_PATH.read_text(encoding="utf-8") if SINGBOX_CONFIG_PATH.is_file() else ""
DEPENDABOT_PATH = ROOT / ".github/dependabot.yml"
DEPENDABOT = DEPENDABOT_PATH.read_text() if DEPENDABOT_PATH.is_file() else ""


def rc11_cleanup_program():
    assembly = WORKFLOWS["test.yml"].split("\n  assemble-draft-rc:\n", 1)[1].split(
        "\n  test-module:\n", 1
    )[0]
    cleanup = assembly.split("      - name: Remove disposable build directories\n", 1)[1]
    start = cleanup.index("          # STCVRC_RC11_CLEANUP_BEGIN\n")
    end = cleanup.index("          # STCVRC_RC11_CLEANUP_END\n", start)
    return textwrap.dedent(cleanup[start:end])


def run_rc11_cleanup(root, env, command_functions=""):
    env = env.copy()
    bash = shutil.which("bash") or "bash"
    runner_temp = str(root)
    if os.name == "nt":
        bash = str(pathlib.Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git" / "bin" / "bash.exe")

        def msys_path(path):
            result = subprocess.run(
                [bash, "-c", 'cygpath -u "$1"', "--", str(path)],
                capture_output=True, text=True, env=env, timeout=15,
            )
            value = result.stdout.strip()
            if result.returncode != 0 or not value.startswith("/"):
                raise RuntimeError("Could not convert the synthetic cleanup path for Git Bash")
            return value

        runner_temp = msys_path(root)
        if env.get("GITHUB_STEP_SUMMARY"):
            env["GITHUB_STEP_SUMMARY"] = msys_path(env["GITHUB_STEP_SUMMARY"])
    env["RC11_TEST_RUNNER_TEMP"] = runner_temp
    script = rc11_cleanup_program() + "\n" + command_functions + '\nrc11_cleanup "$RC11_TEST_RUNNER_TEMP"\n'
    return subprocess.run(
        [bash, "-e", "-u", "-o", "pipefail", "-c", script],
        capture_output=True, text=True, env=env, timeout=15,
    )


class CIContractTests(unittest.TestCase):
    def test_every_pull_request_runs_all_workflows_without_path_filters(self):
        for name, workflow in WORKFLOWS.items():
            with self.subTest(workflow=name):
                in_pull_request = False
                for line in workflow.splitlines():
                    if line == "  pull_request:":
                        in_pull_request = True
                        continue
                    if in_pull_request and line.startswith("  ") and not line.startswith("    ") and line.strip():
                        break
                    if in_pull_request and line.strip() == "paths:":
                        self.fail(f"{name} filters pull_request events by changed paths")

    def test_every_workflow_reruns_when_pull_request_is_edited(self):
        for name, workflow in WORKFLOWS.items():
            with self.subTest(workflow=name):
                pull_request_lines = []
                in_pull_request = False
                for line in workflow.splitlines():
                    if line == "  pull_request:":
                        in_pull_request = True
                        continue
                    if in_pull_request and line.startswith("  ") and not line.startswith("    ") and line.strip():
                        break
                    if in_pull_request:
                        pull_request_lines.append(line)
                types_line = next(
                    (line.strip() for line in pull_request_lines if line.strip().startswith("types:")),
                    "",
                )
                self.assertIn("edited", types_line, f"{name} must rerun when a PR is retargeted")

    def test_codeql_caching_is_disabled(self):
        self.assertIn("CODEQL_OVERLAY_DATABASE_MODE: none", WORKFLOWS["codeql.yml"])
        self.assertIn("dependency-caching: false", WORKFLOWS["codeql.yml"])

    def test_runner_and_review_gates(self):
        self.assertEqual(re.findall(r"runs-on: (.+)", WORKFLOW), ["ubuntu-24.04"])
        self.assertIn("timeout-minutes: 20", WORKFLOW)
        self.assertIn("!github.event.repository.private", WORKFLOW)
        self.assertNotIn("!github.event.pull_request.draft", WORKFLOW, "draft PRs run all checks")
        self.assertNotIn("github.event.pull_request.head.repo.full_name == github.repository", WORKFLOW)
        self.assertIn("permissions:\n  contents: read", WORKFLOW)

    def test_issue10_experiment_reuses_the_existing_runner(self):
        step_name = "Compare OpenVPN Go tests for the experiment branch"
        step = WORKFLOW.split("      - name: " + step_name + "\n", 1)[1].split("\n      - ", 1)[0]
        self.assertEqual(re.findall(r"runs-on: (.+)", WORKFLOW), ["ubuntu-24.04"])
        self.assertNotIn("  openvpn-product-comparison:", WORKFLOW)
        for required in (
            "github.event.pull_request.head.ref == 'codex/issue-10-mihomo-11935-openvpn-compare'",
            "HEAD_REPOSITORY",
            "fixture_root/tools/network-lab/openvpn-compare/ci.sh",
        ):
            self.assertIn(required, step)
        for required in (
            "readonly UPSTREAM_TAG=v1.19.35",
            "readonly UPSTREAM_SHA=af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0",
            "readonly STCVRC_SHA=05feeeb440195ba33f499389aaa6229ed455a769",
            "readonly GO_SHA256=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5",
            "STANDARD_TEST_PATTERN",
            "PUSH_TEST_PATTERN",
            "Test(.*Rekey.*|.*Renegotiate.*|.*SoftReset.*",
            "DataLockProtectsDataChannelSwap",
            "Lzo1xSafe",
            "CompareInitialHandshakeRetriesDeferredPush",
            "-p=2 -mod=readonly -tags=with_gvisor -trimpath -buildvcs=false",
            "timeout 180s go test -v -count=1 -timeout=2m",
            '-run "$PUSH_TEST_PATTERN" ./transport/openvpn',
        ):
            self.assertIn(required, COMPARE_SCRIPT)
        self.assertLess(
            COMPARE_SCRIPT.index('-run "$STANDARD_TEST_PATTERN"'),
            COMPARE_SCRIPT.index('install -m 0644 "$HERE/push_retry_test.go"'),
        )
        self.assertIn('-run "$PUSH_TEST_PATTERN"', COMPARE_SCRIPT)
        self.assertIn("mihomo_adapter_test.go", COMPARE_SCRIPT)
        self.assertIn("stcvrc_adapter_test.go", COMPARE_SCRIPT)
        self.assertIn("return newTestClient(config, packetIO)", MIHOMO_ADAPTER)
        self.assertIn("return NewClient(config, packetIO)", STCVRC_ADAPTER)
        self.assertIn("control.MarkReceived(reset.MessageID)", MIHOMO_ADAPTER)
        self.assertIn("control.QueueAck(reset.MessageID)", MIHOMO_ADAPTER)
        self.assertIn("control.ackPending = appendAck(control.ackPending, reset.MessageID)", STCVRC_ADAPTER)
        for forbidden in ("sudo ", "apt-get", "unshare --net", "python3", "go build", "lab.py", "report.py"):
            self.assertNotIn(forbidden, COMPARE_SCRIPT)
        self.assertIn('t.Logf("OPENVPN_COMPARE_BEHAVIOR_FAIL', COMPARE_PUSH_TEST)
        self.assertNotIn('t.Errorf("OPENVPN_COMPARE_BEHAVIOR_FAIL', COMPARE_PUSH_TEST)
        readme = (HERE / "openvpn-compare" / "README.md").read_text(encoding="utf-8")
        self.assertIn("Only after both baseline runs", readme)
        for unrun in ("idle and idle-local resume", "idle-lzo negotiation", "server-initiated rekey remain unrun",
                      "does not launch OpenVPN", "full core executable"):
            self.assertIn(unrun, readme)

    def test_no_privileged_or_paid_automation_paths(self):
        self.assertEqual(set(WORKFLOWS), {
            "test.yml",
            "stcvrc-network-lab.yml",
            "codeql.yml",
            "dependency-review.yml",
        })
        release_workflow = WORKFLOWS["test.yml"]
        release_job = release_workflow.split("\n  assemble-draft-rc:\n", 1)[1].split("\n  test-module:\n", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", release_job)
        self.assertIn("github.repository == 'smart-tinker/stcvrc'", release_job)
        self.assertIn("github.ref == 'refs/heads/main'", release_job)
        self.assertIn("runs-on: windows-2022", release_job)
        self.assertIn("permissions:\n      contents: write", release_job)
        self.assertIn("!github.event.repository.private", release_job)
        token_env = "GH_TOKEN: ${{ github.token }}"
        self.assertEqual(release_job.count(token_env), 2)
        authorized_steps = (
            "Download only pinned public CVR inputs",
            "Collect Windows source-built license package",
            "Collect rebuilt native Windows license package",
            "Create and read back the draft RC release",
            "Collect exact source-built license package",
        )

        def step_block(step_name):
            pattern = rf"(?m)^(?:      - |        )name: {re.escape(step_name)}\n"
            matches = list(re.finditer(pattern, release_workflow))
            self.assertEqual(len(matches), 1, step_name)
            remainder = release_workflow[matches[0].end():]
            boundaries = [
                match.start()
                for match in (
                    re.search(r"(?m)^      - ", remainder),
                    re.search(r"(?m)^  [a-z0-9_-]+:", remainder),
                )
                if match is not None
            ]
            step_end = min(boundaries, default=len(remainder))
            return remainder[:step_end]

        for step_name in authorized_steps:
            with self.subTest(token_step=step_name):
                step = step_block(step_name)
                self.assertEqual(step.count("GH_TOKEN:"), 1)
                self.assertEqual(step.count(token_env), 1)
        build_steps = (
            "Fresh native Windows core build",
            "Rebuild the exact native Windows source",
            "Build exact source and test actual module graph",
        )
        for step_name in build_steps:
            with self.subTest(token_free_build=step_name):
                self.assertNotIn("GH_TOKEN:", step_block(step_name))
        self.assertEqual(release_job.count("GH_TOKEN:"), 2)
        self.assertEqual(release_workflow.count("GH_TOKEN:"), len(authorized_steps))
        all_workflows = "\n".join(WORKFLOWS.values())
        self.assertEqual(all_workflows.count("GH_TOKEN:"), len(authorized_steps))
        self.assertIn('gh api "repos/$repo/releases" --paginate', release_job)
        self.assertIn("releases/assets/$asset_id", release_job)
        self.assertNotIn("releases/tags/$tag", release_job)
        self.assertIn("cmp --silent", release_job)
        for name, workflow in WORKFLOWS.items():
            self.assertIn("pull_request:\n    branches: [main]", workflow, name)
            self.assertIn("permissions:\n  contents: read", workflow, name)
            self.assertIn("!github.event.repository.private", workflow, name)
            self.assertNotIn("!github.event.pull_request.draft", workflow, name)
            self.assertNotIn("github.event.pull_request.head.repo.full_name == github.repository", workflow, name)
            self.assertTrue(set(re.findall(r"runs-on: (.+)", workflow)) <= {"ubuntu-24.04", "windows-2022"})
        for name in ("test.yml", "stcvrc-network-lab.yml", "codeql.yml"):
            self.assertIn("push:\n    branches: [main]", WORKFLOWS[name], name)

        refs = re.findall(r"^\s*uses:\s*([^\s#]+)", "\n".join(WORKFLOWS.values()), re.MULTILINE)
        self.assertEqual({ref.split("@", 1)[0] for ref in refs}, {
            "actions/checkout",
            "github/codeql-action/init",
            "github/codeql-action/analyze",
            "actions/dependency-review-action",
        })
        self.assertTrue(all(re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref) for ref in refs))
        self.assertIn("security-events: write", WORKFLOWS["codeql.yml"])
        self.assertIn("actions: read", WORKFLOWS["codeql.yml"])
        self.assertNotIn("security-events: write", WORKFLOWS["dependency-review.yml"])

        # GH_TOKEN is limited to the pinned metadata, collector, and gated release steps asserted above.
        for forbidden in ("pull_request_target", "workflow_run:", "schedule:", "tags:",
                          "secrets.", "GITHUB_TOKEN", "write-all",
                          "upload-artifact", "download-artifact", "actions/cache", "sudo ",
                          "--privileged", "self-hosted", "docker ", "--force", "/dispatches"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, "\n".join(WORKFLOWS.values()) + SCRIPT + COMPARE_SCRIPT)

    def test_manual_draft_write_is_not_canceled_by_main_pushes(self):
        workflow = WORKFLOWS["test.yml"]
        self.assertIn("group: ${{ github.workflow }}-${{ github.event_name }}-", workflow)
        self.assertIn("cancel-in-progress: ${{ github.event_name != 'workflow_dispatch' }}", workflow)

    def test_rc11_cleanup_is_scoped_idempotent_and_reports_readback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "_temp"
            root.mkdir()
            for name in ("stcvrc-source-built", "rc-pr-source"):
                nested = root / name / "nested"
                nested.mkdir(parents=True)
                payload = nested / "readonly.txt"
                payload.write_text("synthetic cleanup fixture", encoding="utf-8")
                payload.chmod(0o400)
            keep = root / "keep"
            keep.mkdir()
            (keep / "sentinel").write_text("preserve", encoding="utf-8")
            summary = pathlib.Path(temporary) / "summary.txt"
            env = os.environ.copy()
            env.update({"RC11_READBACK_OUTCOME": "success", "GITHUB_STEP_SUMMARY": str(summary)})

            result = run_rc11_cleanup(root, env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("target=source-built chmod_exit=0 remove_exit=0 remains=no", result.stdout)
            self.assertIn("target=source-checkout chmod_exit=0 remove_exit=0 remains=no", result.stdout)
            self.assertTrue((keep / "sentinel").is_file())
            self.assertNotIn(str(root), result.stdout + result.stderr)
            self.assertIn("readback=success cleanup=passed", summary.read_text(encoding="utf-8"))
            self.assertIn("RC11_CLEANUP result=passed readback=success", result.stdout)

            repeated = run_rc11_cleanup(root, env)
            self.assertEqual(repeated.returncode, 0, repeated.stdout + repeated.stderr)
            self.assertEqual(repeated.stdout.count("remains=no"), 2)
            self.assertEqual(repeated.stdout.count("remove_exit=not-run"), 2)

    def test_rc11_cleanup_reports_each_failure_and_continues(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = pathlib.Path(temporary)
            root = temporary / "_temp"
            root.mkdir()
            for name in ("stcvrc-source-built", "rc-pr-source"):
                (root / name / "nested").mkdir(parents=True)
                (root / name / "nested" / "marker").write_text("synthetic", encoding="utf-8")
            summary = temporary / "summary.txt"
            env = os.environ.copy()
            env.update({
                "RC11_READBACK_OUTCOME": "success",
                "GITHUB_STEP_SUMMARY": str(summary),
            })
            command_functions = textwrap.dedent("""
                chmod() {
                    case "$*" in */stcvrc-source-built) return 13 ;; esac
                    command -p chmod "$@"
                }
                rm() {
                    case "$*" in */rc-pr-source) return 23 ;; esac
                    command -p rm "$@"
                }
            """)

            result = run_rc11_cleanup(root, env, command_functions)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("target=source-built chmod_exit=13 remove_exit=0 remains=no", result.stdout)
            self.assertIn("target=source-checkout chmod_exit=0 remove_exit=23 remains=yes", result.stdout)
            self.assertFalse((root / "stcvrc-source-built").exists())
            self.assertTrue((root / "rc-pr-source").is_dir())
            self.assertNotIn(str(root), result.stdout + result.stderr)
            self.assertIn("readback=success cleanup=failed", summary.read_text(encoding="utf-8"))
            self.assertIn("RC11_CLEANUP result=failed readback=success", result.stdout)

    def test_rc11_cleanup_runs_after_readback_without_release_credentials(self):
        assembly = WORKFLOWS["test.yml"].split("\n  assemble-draft-rc:\n", 1)[1].split(
            "\n  test-module:\n", 1
        )[0]
        self.assertIn("- id: rc11_readback\n        name: Create and read back the draft RC release", assembly)
        self.assertLess(assembly.index("Create and read back the draft RC release"),
                        assembly.index("Remove disposable build directories"))
        cleanup = assembly.split("      - name: Remove disposable build directories\n", 1)[1]
        self.assertIn("if: always()", cleanup)
        self.assertIn("RC11_READBACK_OUTCOME: ${{ steps.rc11_readback.outcome }}", cleanup)
        self.assertIn("# STCVRC_RC11_CLEANUP_BEGIN", cleanup)
        self.assertIn("# STCVRC_RC11_CLEANUP_END", cleanup)
        self.assertNotIn("GH_TOKEN:", cleanup)
        self.assertIn('cygpath -u "$RUNNER_TEMP"', cleanup)
        self.assertIn('rc11_cleanup "$temp_root"', cleanup)
        self.assertIn("All eight assets matched exact byte readback.", assembly)
        self.assertNotIn("gh ", rc11_cleanup_program().lower())
        self.assertIn('test "$tag_ref_state" = COMMIT_VERIFIED', assembly)
    def test_draft_checks_actual_tag_ref_after_asset_readback(self):
        assembly = WORKFLOWS["test.yml"].split("\n  assemble-draft-rc:\n", 1)[1].split("\n  test-module:\n", 1)[0]
        tag_check = assembly.index("tag_ref_state=NOT_CREATED_DRAFT")
        self.assertLess(assembly.index("sha256sum --check SHA256SUMS"), tag_check)
        for guard in ('select(.ref == \\"refs/tags/$tag\\")',
                      'test "$object_sha" = "$HEAD_SHA"',
                      'repos/$repo/git/tags/$object_sha',
                      'test "$tag_ref_state" = COMMIT_VERIFIED'):
            self.assertIn(guard, assembly)

    def test_draft_rc_waits_for_profile_contract(self):
        release_workflow = WORKFLOWS["test.yml"]
        release_job = release_workflow.split("\n  assemble-draft-rc:\n", 1)[1]
        needs = release_job.split("    needs:\n", 1)[1].split("    runs-on:", 1)[0]
        for job in ("source", "profile-contract", "cvr-2-5-10-package", "cvr-windows-payload"):
            self.assertIn("      - " + job + "\n", needs)

    def test_nested_module_tidy_preserves_committed_manifests(self):
        job = WORKFLOWS["test.yml"].split("\n  test-module:\n", 1)[1]
        drift_check = 'git -C "$GITHUB_WORKSPACE/source" diff --exit-code -- test/go.mod test/go.sum'
        self.assertIn("go mod tidy", job)
        self.assertIn(drift_check, job)
        self.assertLess(job.index("go mod tidy"), job.index(drift_check))

    def test_weekly_grouped_dependabot_updates(self):
        self.assertTrue(DEPENDABOT, "missing .github/dependabot.yml")
        ecosystems = re.findall(r"^  - package-ecosystem: (.+)$", DEPENDABOT, re.MULTILINE)
        directories = re.findall(r"^    directory: (.+)$", DEPENDABOT, re.MULTILINE)
        self.assertEqual(ecosystems, ["gomod", "gomod", "github-actions"])
        self.assertEqual(directories, ["/", "/test", "/"])
        self.assertEqual(DEPENDABOT.count("interval: weekly"), 3)
        self.assertEqual(len(re.findall(r"^        - \"\*\"$", DEPENDABOT, re.MULTILINE)), 3)
        self.assertEqual(DEPENDABOT.count("update-types:"), 3)

    def test_dependabot_changes_run_the_contract_check(self):
        self.assertEqual(WORKFLOWS["test.yml"].count(".github/dependabot.yml"), 1,
                         "Dependabot must remain in push paths; every pull request runs")

    def test_templates_capture_downstream_evidence_and_privacy(self):
        bug = (ROOT / ".github/ISSUE_TEMPLATE/bug_report.yml").read_text()
        feature = (ROOT / ".github/ISSUE_TEMPLATE/feature_request.yml").read_text()
        pr = (ROOT / ".github/PULL_REQUEST_TEMPLATE.md").read_text()

        for required in ("STCVRC version", "Source commit", "Binary SHA-256",
                         "Expected result", "Observed result", "Redacted profile/config",
                         "Do not include credentials"):
            with self.subTest(required=required):
                self.assertIn(required, bug)
        self.assertNotIn("mihomo Alpha", bug)
        self.assertNotIn("log level set to `DEBUG`", bug)
        self.assertNotIn("log level 使用 DEBUG", bug)
        self.assertIn("https://github.com/smart-tinker/stcvrc/issues", bug)

        for required in ("Required scenario and upstream gap", "sanitized evidence",
                         "Definition of Done", "Upstream exit and stop conditions"):
            with self.subTest(required=required):
                self.assertIn(required, feature)
        for required in ("Exact tested revision / evidence", "RED must fail",
                         "Native Windows", "No secrets/private operational data"):
            with self.subTest(required=required):
                self.assertIn(required, pr)

        self.assertEqual(WORKFLOWS["test.yml"].count(".github/ISSUE_TEMPLATE/**"), 1,
                         "issue templates must remain in push paths; every pull request runs")
        self.assertEqual(WORKFLOWS["test.yml"].count(".github/PULL_REQUEST_TEMPLATE.md"), 1,
                         "PR template must remain in push paths; every pull request runs")

    def test_exact_inputs_and_separate_candidate_checkout(self):
        pins = dict(re.findall(r"readonly (\w+)=([0-9a-f]+)\n", SCRIPT))
        self.assertEqual(pins, {
            "SOURCE_COMMIT": "086a62c3ce9a77f650786ae2eae92b68909d49e1",
            "CORE_SHA256": "d40adc330243b201d4bf060ad23f9fb9fbbd90aba846d295be842663bed5aa99",
            "GO_SHA256": "9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec",
            "XRAY_ZIP_SHA256": "e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214",
            "XRAY_SHA256": "cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1",
        })
        self.assertIn('cd "$work/source"', SCRIPT)
        self.assertIn('-mod=readonly', SCRIPT)
        self.assertIn('--check-tls-rejection', SCRIPT)
        self.assertNotIn('build-windows.ps1', SCRIPT)

    def test_candidate_go_toolchain_matches_historical_and_active_builds(self):
        manifest = json.loads((ROOT / "candidates/cvr-2.5.10/inputs.json").read_text(encoding="utf-8"))
        historical_builder = (ROOT / "tools/network-lab/ci.sh").read_text(encoding="utf-8")
        version = manifest["core"]["goVersion"]
        self.assertEqual(version, "1.26.11")
        self.assertIn(f"go{version}.linux-amd64.tar.gz", historical_builder)
        self.assertIn(f"readonly GO_SHA256={manifest['core']['goArchiveSha256']}", historical_builder)

        builder = (ROOT / "tools/source-build/ci.sh").read_text(encoding="utf-8")
        self.assertIn("go1.26.12.linux-amd64.tar.gz", builder)
        self.assertIn("go1.26.12.windows-amd64.zip", builder)
        self.assertIn("625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f", builder)
        self.assertIn("9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4", builder)

        job = WORKFLOWS["test.yml"].split("\n  cvr-windows-payload:\n", 1)[1].split("\n  assemble-draft-rc:\n", 1)[0]
        self.assertIn('tools/source-build/ci.sh', job)
        self.assertIn('STCVRC_BUILD_JSON', job)
        self.assertIn('CUSTOM_CORE_SHA256', job)

    def test_build_temporaries_and_cleanup_are_scoped(self):
        self.assertIn('${RUNNER_TEMP:-$HERE}/stcvrc-ci.XXXXXXXX', SCRIPT)
        self.assertIn('export TMPDIR="$work/tmp" GOTMPDIR="$work/tmp"', SCRIPT)
        self.assertIn('"$work/go/bin/go" clean -modcache', SCRIPT)
        self.assertIn('available_kb < 6 * 1024 * 1024', SCRIPT)
        self.assertNotIn('rm -rf /tmp', SCRIPT)


    def test_native_evidence_retains_a_failed_build_collector_status(self):
        job = WORKFLOWS["test.yml"].split("\n  cvr-windows-payload:\n", 1)[1].split("\n  assemble-draft-rc:\n", 1)[0]
        self.assertIn('test ! -e "$root"', job)
        self.assertIn('test -f "$root/output/build.json"', job)
        self.assertIn('exit "$build_status"', job)
        self.assertIn("steps.build.outputs.core-sha256 != ''", job)
        self.assertIn("steps.loopback.outcome == 'success'", job)
        self.assertIn("steps.payloads.outcome == 'success'", job)
        self.assertNotIn("continue-on-error:", job)

    def test_windows_acceptance_binds_same_job_build_report_and_bytes(self):
        for name in ("windows_install_update.ps1", "windows_native_acceptance.ps1"):
            source = (HERE / name).read_text(encoding="utf-8")
            with self.subTest(script=name):
                for guard in ("STCVRC_BUILD_JSON", "$build.recipe_commit -ne $recipeSha",
                              "$build.build_host -ne 'windows/amd64'", "$coreEntries.Count -ne 1",
                              "$coreEntries[0].size", "Get-FileHash", "$coreSha"):
                    self.assertIn(guard, source)
                self.assertNotIn("d72784d98a44b90e561c701589c50f53074958d7cef656607ee5be1143b36c87", source)
        installer = (HERE / "windows_install_update.ps1").read_text(encoding="utf-8")
        for guard in ("1.19.33-STCVRC-rc.11", "$build.core_source_commit",
                      "a884ad53a3999dd35acab979e0bb040c47f6dbc9", "$build.selected_dependency_versions",
                      "github.com/gobwas/ws", "github.com/insomniacslk/dhcp",
                      "windows_core_identity.ps1",
                      "$expectedCoreVersion = Get-StcvrcWindowsCoreVersionIdentity -Build $build",
                      "Test-StcvrcWindowsCoreVersionOutput -VersionLines",
                      "Assert-StcvrcWindowsCoreVersionOutputVectors"):
            with self.subTest(guard=guard):
                self.assertIn(guard, installer)
        self.assertNotIn("$manifest.windowsNativeCandidate", installer)
        self.assertNotIn("stcvrc-1.19.33-rc.9", installer)
        identity = installer.split("$coreSha = [string]$coreEntries[0].sha256", 1)[1].split("$installerPaths =", 1)[0]
        self.assertLess(identity.index("(Get-Item -LiteralPath $env:CUSTOM_CORE).Length"),
                        identity.index("$env:CUSTOM_CORE -v"))
        self.assertLess(identity.index("Get-FileHash -LiteralPath $env:CUSTOM_CORE"),
                        identity.index("$env:CUSTOM_CORE -v"))
        workflow_identity = WORKFLOWS["test.yml"].split(
            "      - name: Verify and extract pinned CVR installers without running them", 1
        )[1].split("      - name: Install, native acceptance, then recover to 2.5.8", 1)[0]
        self.assertIn("Get-StcvrcWindowsCoreVersionIdentity -Build $build", workflow_identity)
        self.assertIn("Test-StcvrcWindowsCoreVersionOutput -VersionLines", workflow_identity)
        self.assertNotIn("StartsWith(", workflow_identity)
        windows_job = WORKFLOWS["test.yml"].split(chr(10) + "  cvr-windows-payload:" + chr(10), 1)[1].split(
            chr(10) + "  assemble-draft-rc:" + chr(10), 1
        )[0]
        self.assertLess(windows_job.index('core.stat().st_size == entry["size"]'),
                        windows_job.index("$stockCore -v"))
        self.assertLess(workflow_identity.index("Get-Item -LiteralPath $stockCore"),
                        workflow_identity.index("$stockCore -v"))
        self.assertLess(workflow_identity.index("Get-FileHash -LiteralPath $stockCore"),
                        workflow_identity.index("$stockCore -v"))
        identity_helper = (HERE / "windows_core_identity.ps1").read_text(encoding="utf-8")
        self.assertIn("function Get-StcvrcWindowsCoreVersionIdentity", identity_helper)
        self.assertIn("function Test-StcvrcWindowsCoreVersionOutput", identity_helper)
        self.assertIn("function Assert-StcvrcWindowsCoreVersionOutputVectors", identity_helper)
        self.assertIn("'Use tags: with_gvisor'", identity_helper)
        self.assertIn("$expected.Replace('rc.11', 'rc.9')", identity_helper)

    def test_windows_installer_update_gate_is_wired_into_existing_runner(self):
        workflow = WORKFLOWS["test.yml"]
        job = workflow.split("\n  cvr-windows-payload:\n", 1)[1].split("\n  assemble-draft-rc:\n", 1)[0]
        self.assertIn("windows_install_update.ps1", job,
                      "pinned Windows install/update smoke is not wired into the existing job")
        script = (HERE / "windows_install_update.ps1").read_text(encoding="utf-8")
        for required in ("GITHUB_ACTIONS", "2.5.8", "2.5.10", "'/UPDATE'", "clash_verge_service", "Invoke-NativePhase"):
            with self.subTest(required=required):
                self.assertIn(required, script)
        self.assertLess(script.index("Invoke-NativePhase -Phase seed"), script.index("Invoke-NativePhase -Phase exercise"))
        self.assertLess(script.index("Invoke-NativePhase -Phase exercise"), script.index("Invoke-NativePhase -Phase recovery"))


    def test_source_job_parses_native_windows_powershell_before_build(self):
        workflow = WORKFLOWS["test.yml"]
        job = workflow.split("\n  source:\n", 1)[1].split("\n  profile-contract:\n", 1)[0]
        step_name = "Parse native Windows acceptance PowerShell"
        parse_step = job.split("      - name: " + step_name, 1)[1].split("      - name:", 1)[0]
        self.assertIn("pwsh -NoLogo -NoProfile -NonInteractive", parse_step)
        self.assertIn("[System.Management.Automation.Language.Parser]::ParseFile", parse_step)
        self.assertIn("[ref]$parseErrors", parse_step)
        self.assertIn("$parseErrors.Count -gt 0", parse_step)
        self.assertIn("windows_native_acceptance.ps1", parse_step)
        self.assertIn("windows_install_update.ps1", parse_step)
        self.assertLess(job.index("Read the source revision being checked"), job.index(step_name))
        self.assertLess(job.index(step_name), job.index("Install checksum-pinned Go and workflow linter"))


    def test_native_powershell_is_parsed_before_core_setup(self):
        workflow = WORKFLOWS["test.yml"]
        job = workflow.split("\n  cvr-windows-payload:\n", 1)[1].split("\n  assemble-draft-rc:\n", 1)[0]
        fetch = job.split("      - name: Fetch the exact PR source", 1)[1].split(
            "      - name: Fresh native Windows core build", 1
        )[0]
        self.assertIn("[System.Management.Automation.Language.Parser]::ParseFile", fetch)
        self.assertIn("[ref]$parseErrors", fetch)
        self.assertIn("$parseErrors.Count -gt 0", fetch)
        self.assertLess(fetch.index("Parser]::ParseFile"), job.index("Fresh native Windows core build"))


    def test_draft_assembly_uses_exact_native_tested_bytes_and_complete_package(self):
        assembly = WORKFLOWS["test.yml"].split("\n  assemble-draft-rc:\n", 1)[1].split("\n  test-module:\n", 1)[0]
        self.assertIn("tag=stcvrc-1.19.33-rc.11", assembly)
        self.assertIn('"1.19.33-STCVRC-rc.11"', assembly)
        self.assertIn('"core_source_commit"] == "a884ad53a3999dd35acab979e0bb040c47f6dbc9"', assembly)
        self.assertIn('"selected_dependency_versions"] ==', assembly)
        self.assertIn("RC11 — source-built candidate", assembly)
        self.assertNotIn("rc.9", assembly)
        self.assertNotIn("RC9", assembly)
        self.assertIn("runs-on: windows-2022", assembly)
        for gate in ("source", "vulnerability-scan", "profile-contract", "cvr-2-5-10-package", "cvr-windows-payload", "test-module", "license-audit"):
            self.assertIn("      - " + gate, assembly)
        for guard in ("needs.cvr-windows-payload.outputs.core-sha256",
                      "needs.cvr-windows-payload.outputs.wasm-sha256",
                      'core["sha256"] == native_sha == digest(out / "verge-mihomo.exe")',
                      'build["wasm_sha256"] == native_wasm',
                      'cmp --silent "$out/$name" "$readback/$name"',
                      "sha256sum --check SHA256SUMS",
                      "THIRD-PARTY-NOTICES.txt", "THIRD-PARTY-SOURCES.json",
                      '"productionDeployment": "NOT_AUTHORIZED"'):
            with self.subTest(guard=guard):
                self.assertIn(guard, assembly)
        self.assertNotIn("--clobber", assembly)

    def test_installed_gui_matches_exact_extracted_release_payload(self):
        workflow = WORKFLOWS["test.yml"]
        script = (HERE / "windows_install_update.ps1").read_text(encoding="utf-8")
        for required in (
            "CVR_258_GUI_SHA256",
            "CVR_2510_GUI_SHA256",
            "$guiPath = Join-Path $fullPath 'clash-verge.exe'",
            "Get-FileHash -LiteralPath $guiPath -Algorithm SHA256",
            "Installed CVR GUI SHA256 mismatch",
        ):
            with self.subTest(required=required):
                self.assertIn(required, workflow + script)


    def test_rc_manifest_is_read_back_as_exact_bytes(self):
        assembly = WORKFLOWS["test.yml"].split("\n  assemble-draft-rc:\n", 1)[1].split("\n  test-module:\n", 1)[0]
        self.assertIn('"schemaVersion": 3', assembly)
        self.assertIn('cmp --silent "$out/$name" "$readback/$name"', assembly)

    def test_failover_labs_use_fresh_mit_lzo_source_on_linux_and_windows(self):
        source_sha = "086a62c3ce9a77f650786ae2eae92b68909d49e1"
        manifest = json.loads((HERE.parents[1] / "candidates/cvr-2.5.10/inputs.json").read_text())
        self.assertEqual(manifest["core"]["sourceCommit"], source_sha)
        self.assertIn(f"readonly SOURCE_COMMIT={source_sha}", SCRIPT)

        self.assertIn("STCVRC_CORE_PATH", WINDOWS)
        self.assertIn("STCVRC_CORE_SHA256", WINDOWS)
        self.assertNotIn("stcvrc-1.19.33-rc.1", WINDOWS)
        self.assertNotIn("CORE_URL", WINDOWS)
        self.assertIn("Fresh STCVRC build path and SHA are required", WINDOWS)

        source_workflow = WORKFLOWS["test.yml"]
        job = source_workflow.split(chr(10) + "  cvr-windows-payload:" + chr(10), 1)[1].split(
            chr(10) + "  assemble-draft-rc:" + chr(10), 1
        )[0]
        self.assertIn("Fresh native Windows core build", job)
        builder = (ROOT / "tools/source-build/ci.sh").read_text(encoding="utf-8")
        self.assertIn("a884ad53a3999dd35acab979e0bb040c47f6dbc9", builder)
        self.assertIn("3463190838eb642ba8324c6a4011acdea52495a8", builder)
        self.assertIn("STCVRC_BUILD_JSON", job)
        self.assertIn("Test fresh Windows candidate over loopback", job)
        self.assertLess(job.index("Fresh native Windows core build"),
                        job.index("Test fresh Windows candidate over loopback"))
        self.assertIn("STCVRC_CORE_PATH", job)
        self.assertIn("python windows.py", job)
        self.assertNotIn("  windows-exe-lab:", WORKFLOW)
        self.assertIn("readonly VERSION=1.19.33-STCVRC-candidate-mit-lzo-20261111", SCRIPT)
        self.assertIn("readonly BUILD_TIME=2026-11-11T00:00:00Z", SCRIPT)
        self.assertIn("github.com/anchore/go-lzo v0.1.1", SCRIPT)
        self.assertIn("github.com/rasky/go-lzo", SCRIPT)
        self.assertIn("core_sha256=", SCRIPT)
        self.assertIn('--core-sha256 "$core_sha256"', SCRIPT)


    def test_test_module_dependency_changes_run_protocol_suite(self):
        workflow = WORKFLOWS["test.yml"]
        self.assertEqual(workflow.count("      - test/**"), 1,
                         "test module changes must remain in push filters; all pull requests run")
        self.assertIn("  test-module:" + chr(10), workflow,
                      "the test module needs its own fresh hosted-runner job")
        job = workflow.split(chr(10) + "  test-module:" + chr(10), 1)[1]
        self.assertIn("runs-on: ubuntu-24.04", job)
        self.assertIn("timeout-minutes: 30", job)
        self.assertIn("working-directory: source/test", job)
        self.assertIn("go mod tidy", job)
        expected = "go test -p=1 -v -mod=readonly -count=1 -timeout=25m ./..."
        self.assertIn(expected, job)
        self.assertNotIn("-skip=", job)
        self.assertIn("Full nested test-module suite completed from clean Go caches.", job)
        self.assertNotIn("This is not a full-suite pass", job)
        self.assertIn("go mod verify", job)
        condition = job.split("    runs-on:", 1)[0]
        self.assertNotIn("github.event_name != 'workflow_dispatch'", condition)



    def test_vulnerability_scan_covers_exact_root_candidate_and_test_modules(self):
        workflow = WORKFLOWS["test.yml"]
        source_build = (ROOT / "tools/source-build/ci.sh").read_text(encoding="utf-8")
        scan_job = workflow.split("\n  vulnerability-scan:\n", 1)[1].split("\n  source:\n", 1)[0]
        self.assertIn("golang.org/x/vuln/cmd/govulncheck@v1.1.4", scan_job)
        self.assertIn("SOURCE_SHA", scan_job)
        self.assertIn("working-directory: source/test", scan_job)
        self.assertNotIn("CANDIDATE_SOURCE_SHA", scan_job)
        self.assertNotIn("086a62c3ce9a77f650786ae2eae92b68909d49e1", scan_job)
        self.assertNotIn(r"\\n", scan_job)
        self.assertNotIn("runner.temp", scan_job)
        self.assertIn("RUNNER_TEMP", scan_job)
        self.assertEqual(scan_job.count("continue-on-error: true"), 3)
        self.assertIn("Enforce current-source and nested test-module vulnerability scans", scan_job)
        self.assertEqual(
            scan_job.count("run: govulncheck -show verbose -tags=with_gvisor ./..."), 2
        )
        self.assertIn(
            "run: govulncheck -show verbose -tags=with_gvisor -test ./...", scan_job
        )

        x_module_versions = {
            "golang.org/x/crypto": "v0.60.0",
            "golang.org/x/net": "v0.64.0",
            "golang.org/x/sync": "v0.25.0",
            "golang.org/x/sys": "v0.50.0",
            "golang.org/x/term": "v0.48.0",
            "golang.org/x/text": "v0.44.0",
            "golang.org/x/tools": "v0.52.0",
            "golang.org/x/mod": "v0.42.0",
            "golang.org/x/telemetry": "v0.0.0-20261009151841-97e8ea77aa2a",
        }
        for module_file in (ROOT / "go.mod", ROOT / "test/go.mod"):
            content = module_file.read_text(encoding="utf-8")
            self.assertIn("github.com/gobwas/ws v1.5.0", content)
            self.assertIn(
                "github.com/insomniacslk/dhcp v0.0.0-20260719225207-c76316d4aa82",
                content,
            )
            expected_module_versions = x_module_versions
            if module_file == ROOT / "test/go.mod":
                self.assertNotIn("golang.org/x/telemetry ", content, str(module_file))
                expected_module_versions = {
                    module: version
                    for module, version in x_module_versions.items()
                    if module != "golang.org/x/telemetry"
                }
            for module, version in expected_module_versions.items():
                self.assertIn(f"{module} {version}", content, str(module_file))

        self.assertIn(
            'fetch_source "$core" https://github.com/smart-tinker/stcvrc.git '
            "a884ad53a3999dd35acab979e0bb040c47f6dbc9",
            source_build,
        )
        self.assertIn('gobwas_version="v1.5.0"', source_build)
        self.assertIn(
            'dhcp_version="v0.0.0-20260719225207-c76316d4aa82"', source_build
        )
        effective_modfile = (
            'GOFLAGS="-modfile=$(native_path "$core/.ci-build.mod") -mod=readonly -p=2"'
        )
        graph = 'go list -m all > "$root/output/modules.txt"'
        candidate_scan = "govulncheck -tags=with_gvisor ./..."
        self.assertIn(effective_modfile, source_build)
        self.assertIn(graph, source_build)
        self.assertLess(source_build.index(effective_modfile), source_build.index(graph))
        self.assertLess(source_build.index(graph), source_build.index(candidate_scan))
        self.assertEqual(source_build.count(candidate_scan), 1)
        self.assertNotIn("continue-on-error", source_build)
        self.assertIn(
            'grep -Fqx "github.com/gobwas/ws $gobwas_version"',
            source_build,
        )
        self.assertIn(
            'grep -Fqx "github.com/insomniacslk/dhcp $dhcp_version"',
            source_build,
        )
        self.assertIn('x_net_version="v0.64.0"', source_build)
        self.assertIn(
            'go mod edit -modfile=.ci-build.mod -require="golang.org/x/net@$x_net_version"',
            source_build,
        )
        for module, version in x_module_versions.items():
            self.assertIn(f"grep -Fqx '{module} {version}'", source_build)
            self.assertIn(f'"{module}": "{version}"', source_build)
        assembly = WORKFLOWS["test.yml"].split("\n  assemble-draft-rc:\n", 1)[1].split(
            "\n  test-module:\n", 1
        )[0]
        for module, version in x_module_versions.items():
            self.assertIn(f'"{module}": "{version}"', assembly)

        self.assertIn('$1 == "dep" && $2 == module {', source_build)
        self.assertIn("if ($3 != version) wrong=1", source_build)
        self.assertIn("if (found != 1 || wrong) exit 1", source_build)

        self.assertEqual(source_build.count('--core-sha256 "$linux_sha"'), 2)
        self.assertIn("--check-tls-rejection", source_build)
        self.assertIn('"$root/output/failover.json"', source_build)
        self.assertIn('"$root/output/tls.json"', source_build)
        self.assertIn('"selected_dependency_versions"', source_build)
        self.assertIn('"core_source_commit"', source_build)
        self.assertIn('"artifacts": [', source_build)
        self.assertIn("digest(output/name)", source_build)

        license_job = workflow.split("\n  license-audit:\n", 1)[1]
        build_step = license_job.index('bash "$recipe/tools/source-build/ci.sh"')
        collect_step = license_job.index('bash "$helper"', build_step)
        self.assertLess(build_step, collect_step)
        source_job = workflow.split("\n  source:\n", 1)[1].split("\n  profile-contract:\n", 1)[0]
        self.assertIn("    needs: vulnerability-scan", source_job)


    def test_issue25_unresolved_protocol_cases_run_individually(self):
        job = WORKFLOWS["test.yml"].split(chr(10) + "  test-module:" + chr(10), 1)[1]
        self.assertIn("Run each issue-25 protocol case independently", job)
        step = job.split("      - name: Run each issue-25 protocol case independently", 1)[1]
        self.assertIn("        working-directory: source/test", step)
        for name in (
            "TestMihomo_Hysteria",
            "TestMihomo_ShadowsocksUoT",
            "TestMihomo_TrojanGrpc",
            "TestMihomo_VlessXTLS",
            "TestMihomo_VmessPacketAddr",
            "TestMihomo_VmessWebsocketXray0RTT",
        ):
            with self.subTest(name=name):
                self.assertIn(name, job)
        self.assertIn('go test -p=1 -v -mod=readonly -count=1 -timeout=25m -run="^${case_name}$" .', job)
        candidate_cases = (
            "TestMihomo_Hysteria",
            "TestMihomo_ShadowsocksUoT",
            "TestMihomo_TrojanGrpc",
            "TestMihomo_VlessXTLS",
            "TestMihomo_VmessPacketAddr",
            "TestMihomo_VmessWebsocketXray0RTT",
        )
        for name in candidate_cases:
            with self.subTest(candidate=name):
                self.assertIn(name, job)
        self.assertIn("candidate_sha=086a62c3ce9a77f650786ae2eae92b68909d49e1", job)
        self.assertIn('run_v33_case "$candidate_case" -p=1 -v -mod=readonly -count=1 -timeout=10m -run="^${candidate_case}$" .', job)

    def test_hysteria_udp_runs_on_both_exact_33_comparisons(self):
        self.assertIn('if os.Getenv("STCVRC_COMPARE_V33_HYSTERIA_UDP") == "1"', HYSTERIA_TESTS)
        job = WORKFLOWS["test.yml"].split(chr(10) + "  test-module:" + chr(10), 1)[1]
        step = job.split("      - name: Run each issue-25 protocol case independently", 1)[1]
        self.assertIn("run_v33_case() {", step)
        self.assertIn('STCVRC_COMPARE_V33_HYSTERIA_UDP=1 go test "$@"', step)
        self.assertIn('if run_v33_case "$baseline_case"', step)
        self.assertIn('if run_v33_case "$candidate_case"', step)

    def test_issue25_compares_the_same_cases_on_exact_33_sources(self):
        job = WORKFLOWS["test.yml"].split(chr(10) + "  test-module:" + chr(10), 1)[1]
        step = job.split("      - name: Run each issue-25 protocol case independently", 1)[1]
        self.assertIn("upstream_sha=3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8", step)
        self.assertIn("candidate_sha=086a62c3ce9a77f650786ae2eae92b68909d49e1", step)
        self.assertIn("https://github.com/MetaCubeX/mihomo.git", step)
        self.assertIn("SOURCE_SHA: ${{ github.event.pull_request.head.sha || github.sha }}", step)
        self.assertIn('test "$(git -C "$upstream" rev-parse HEAD)" = "$upstream_sha"', step)
        self.assertIn('test "$(git -C "$candidate" rev-parse HEAD)" = "$candidate_sha"', step)
        for name in (
            "TestMihomo_Hysteria",
            "TestMihomo_ShadowsocksUoT",
            "TestMihomo_TrojanGrpc",
            "TestMihomo_VmessWebsocketXray0RTT",
            "TestMihomo_VlessXTLS",
            "TestMihomo_VmessPacketAddr",
        ):
            with self.subTest(name=name):
                self.assertIn(name, step)
        baseline_cases = step.split("for baseline_case in \\\n", 1)[1].split("; do", 1)[0]
        candidate_cases = step.split("for candidate_case in \\\n", 1)[1].split("; do", 1)[0]
        self.assertIn("TestMihomo_VlessXTLS", baseline_cases)
        self.assertIn("TestMihomo_VmessPacketAddr", baseline_cases)
        self.assertIn("TestMihomo_VlessXTLS", candidate_cases)
        self.assertIn("TestMihomo_VmessPacketAddr", candidate_cases)
        self.assertIn('run_v33_case "$baseline_case" -p=1 -v -mod=readonly -count=1 -timeout=10m -run="^${baseline_case}$" .', step)
        self.assertIn('run_v33_case "$candidate_case" -p=1 -v -mod=readonly -count=1 -timeout=10m -run="^${candidate_case}$" .', step)
        self.assertIn('GOCACHE="$RUNNER_TEMP/issue-25-upstream-go-cache"', step)
        self.assertIn('GOCACHE="$RUNNER_TEMP/issue-25-candidate-go-cache"', step)
        self.assertIn('cp -a "$GITHUB_WORKSPACE/source/test" "$upstream/test"', step)
        self.assertIn('cp -a "$GITHUB_WORKSPACE/source/test" "$candidate/test"', step)

    def test_issue25_selected_xray_fixtures_use_digest_pinned_image(self):
        uot = SS_TESTS.split("func TestMihomo_ShadowsocksUoT", 1)[1].split("\nfunc ", 1)[0]
        self.assertIn("Image:        ImageSingBox", uot)
        self.assertNotIn("ImageXray", uot)
        self.assertIn('sing-box-shadowsocks.json', uot)
        self.assertIn('ImageSingBox        = "ghcr.io/sagernet/sing-box:v1.12.0@sha256:d7403cae8ffa17529b8676402346f2ca185a56dae8d90b73822d51421a850541"', CLASH_TESTS)
        self.assertTrue(SINGBOX_CONFIG, "missing pinned sing-box UoT server fixture")

    def test_issue25_xray_fixtures_allow_only_loopback_probe_endpoint(self):
        expected = [{
            "action": "allow",
            "network": "tcp,udp",
            "port": "10001",
            "ip": ["127.0.0.1/32"],
        }]
        for name in ("trojan-grpc.json", "vmess-ws-xray-0rtt.json"):
            with self.subTest(config=name):
                config = json.loads((ROOT / "test/config" / name).read_text(encoding="utf-8"))
                settings = config["outbounds"][0].get("settings", {})
                self.assertEqual(settings.get("finalRules"), expected)


    def test_hysteria_uses_bounded_echoes(self):
        case = HYSTERIA_TESTS.split("func TestMihomo_Hysteria", 1)[1].split(chr(10) + "}", 1)[0]
        self.assertIn("shortcut: run UDP only in the exact .33 comparison; the .29 baseline retains TCP coverage.", case)
        self.assertIn("testPingPongWithConn", case)
        udp_guard = 'if os.Getenv("STCVRC_COMPARE_V33_HYSTERIA_UDP") == "1" {'
        self.assertIn(udp_guard, case)
        udp = case.split(udp_guard, 1)[1]
        self.assertIn("testPingPongWithPacketConn", udp)
        self.assertNotIn("testSuit", case)
        self.assertNotIn("testLargeData", case)

    def test_issue25_uot_fixture_blocks_external_egress(self):
        self.assertTrue(SINGBOX_CONFIG, "missing pinned sing-box UoT server fixture")
        if not SINGBOX_CONFIG:
            return
        config = json.loads(SINGBOX_CONFIG)
        self.assertEqual(config["inbounds"][0]["type"], "shadowsocks")
        self.assertEqual(config["inbounds"][0]["listen_port"], 10002)
        self.assertEqual(config["inbounds"][0]["method"], "aes-128-gcm")
        self.assertEqual(config["route"]["rules"], [{
            "network": ["udp"],
            "outbound": "direct",
        }, {
            "network": ["tcp", "udp"],
            "ip_cidr": ["127.0.0.1/32"],
            "port": 10001,
            "outbound": "direct",
        }])
        self.assertEqual(config["outbounds"][0]["bind_interface"], "lo")
        self.assertEqual(config["route"]["final"], "block")

    def test_issue25_exact_upstream_failures_fail_the_job(self):
        job = WORKFLOWS["test.yml"].split(chr(10) + "  test-module:" + chr(10), 1)[1]
        step = job.split("      - name: Run each issue-25 protocol case independently", 1)[1]
        self.assertIn(
            "if (( case_status != 0 || upstream_status != 0 || candidate_status != 0 )); then exit 1; fi",
            step,
        )

    def test_issue25_legacy_vless_xtls_is_an_explicit_unsupported_assertion(self):
        source = (ROOT / "test/vless_test.go").read_text(encoding="utf-8")
        case = source.split("func TestMihomo_VlessXTLS", 1)[1].split("\nfunc ", 1)[0]
        self.assertIn('Flow:           "xtls-rprx-direct"', case)
        self.assertIn('assert.ErrorContains(t, err, "unsupported xtls flow type: xtls-rprx-direct")', case)
        self.assertNotIn("startContainer(", case)


    def test_candidate_and_rc_builds_report_embedded_go_modules(self):
        workflow = WORKFLOWS["test.yml"]
        package = workflow.split("\n  cvr-2-5-10-package:\n", 1)[1].split("\n  cvr-windows-payload:\n", 1)[0]
        self.assertIn('go version -m "$binary"', package)
        assembly = workflow.split("\n  assemble-draft-rc:\n", 1)[1].split("\n  test-module:\n", 1)[0]
        builder = (ROOT / "tools/source-build/ci.sh").read_text(encoding="utf-8")
        self.assertIn('bash "$recipe/tools/source-build/ci.sh"', assembly)
        self.assertIn('go version -m "$root/output/verge-mihomo.exe"', builder)


    def test_current_source_binary_modules_are_recorded(self):
        source_job = WORKFLOWS["test.yml"].split("\n  source:\n", 1)[1].split("\n  profile-contract:\n", 1)[0]
        self.assertIn('go version -m "$RUNNER_TEMP/core-linux" | tee -a "$GITHUB_STEP_SUMMARY"', source_job)
        self.assertIn('go version -m "$RUNNER_TEMP/core-windows.exe" | tee -a "$GITHUB_STEP_SUMMARY"', source_job)


    def test_all_pull_request_sources_run_without_a_same_repository_guard(self):
        for name, workflow in WORKFLOWS.items():
            with self.subTest(workflow=name):
                self.assertNotIn(
                    "github.event.pull_request.head.repo.full_name == github.repository",
                    workflow,
                    f"{name} skips fork pull requests",
                )

    def test_pr_sources_are_checked_against_event_sha_before_checkout(self):
        source = WORKFLOWS["test.yml"]
        pr_number_binding = "PR_NUMBER: " + "$" + "{{ github.event.pull_request.number || '' }}"
        self.assertEqual(5, source.count(pr_number_binding))
        self.assertNotIn("SOURCE_REF", source)

        helper_pattern = r"(?ms)^          fetch_exact_sha\(\) \{\n.*?^          \}\n"
        helpers = re.findall(helper_pattern, source)
        self.assertEqual(4, len(helpers))
        helpers = [textwrap.dedent(helper) for helper in helpers]
        self.assertEqual(1, len(set(helpers)))
        bash = shutil.which("bash")
        expected_sha = "a" * 40
        other_sha = "b" * 40
        mock_git = r"""git() {
            local call=" $* "
            if [[ "$call" == *" fetch "* ]]; then
                if [[ "$call" == *"$EXPECTED_SHA"* ]]; then
                    events="$events direct"
                    return 1
                fi
                if [[ "$call" == *"refs/pull/$PR_NUMBER/head"* ]]; then
                    events="$events fallback"
                    [[ "$FAIL_FALLBACK" == 0 ]]
                    return $?
                fi
            fi
            if [[ "$call" == *" rev-parse FETCH_HEAD "* ]]; then
                printf '%s\n' "$FETCH_SHA"
                return 0
            fi
            if [[ "$call" == *" checkout "* ]]; then
                events="$events checkout"
                return 0
            fi
            if [[ "$call" == *" rev-parse HEAD "* ]]; then
                printf '%s\n' "$HEAD_SHA"
                return 0
            fi
            return 99
        }"""
        cases = (
            ("matching fallback", 0, expected_sha, expected_sha, ["direct", "fallback", "checkout"]),
            ("both fetches fail", 1, expected_sha, expected_sha, ["direct", "fallback"]),
            ("wrong FETCH_HEAD", 0, other_sha, expected_sha, ["direct", "fallback"]),
            ("wrong HEAD", 0, expected_sha, other_sha, ["direct", "fallback", "checkout"]),
        )
        if bash is not None:
            for index, helper in enumerate(helpers):
                for case_name, fail_fallback, fetched_sha, head_sha, expected_events in cases:
                    with self.subTest(bash_source_block=index, scenario=case_name):
                        fetch_head_check = helper.index('[[ "$fetched_sha" == "$expected_sha" ]]')
                        checkout = helper.index('checkout --quiet --detach "$expected_sha"')
                        head_read = helper.index("rev-parse HEAD")
                        head_check = helper.index('[[ "$actual_sha" == "$expected_sha" ]]')
                        self.assertLess(fetch_head_check, checkout)
                        self.assertLess(checkout, head_read)
                        self.assertLess(head_read, head_check)
                        script = "\n".join((
                            "set -uo pipefail",
                            f"EXPECTED_SHA={expected_sha}",
                            f"FETCH_SHA={fetched_sha}",
                            f"HEAD_SHA={head_sha}",
                            f"FAIL_FALLBACK={fail_fallback}",
                            "PR_NUMBER=148",
                            "events=''",
                            mock_git,
                            helper,
                            'if fetch_exact_sha /fixture "$EXPECTED_SHA" true; then status=0; else status=$?; fi',
                            'printf "%s\\n" "$events"',
                            'exit "$status"',
                        ))
                        result = subprocess.run([bash, "-c", script], text=True, capture_output=True)
                        expected_status = 0 if case_name == "matching fallback" else 1
                        self.assertEqual(expected_status, result.returncode, result.stderr)
                        event_tokens = result.stdout.splitlines()[-1].split()
                        self.assertEqual(expected_events, event_tokens)
                        success_marker = "Verified exact source SHA:"
                        if expected_status == 0:
                            self.assertIn(f"{success_marker} {expected_sha}", result.stdout)
                        else:
                            self.assertNotIn(success_marker, result.stdout)
                        if case_name == "both fetches fail":
                            self.assertIn("actual=unknown", result.stderr)
                        if case_name == "wrong FETCH_HEAD":
                            self.assertIn(f"actual={other_sha}", result.stderr)
                        if case_name == "wrong HEAD":
                            self.assertIn(f"actual={other_sha}", result.stderr)

        stage_job = source.split("\n  rc11-stage-contract:\n", 1)[1].split(
            "\n  cvr-2-5-10-package:\n", 1
        )[0]
        self.assertIn("if ($env:SOURCE_SHA -notmatch '^[0-9a-f]{40}$')", stage_job)
        self.assertIn("function Invoke-GitQuiet", stage_job)
        self.assertIn("2>$null", stage_job)
        sha_guard = stage_job.index("if ($env:SOURCE_SHA -notmatch '^[0-9a-f]{40}$')")
        direct_fetch = stage_job.index("$fetchResult = Invoke-GitQuiet -GitArguments $fetchArgs")
        fallback_condition = stage_job.index("if ($fetchResult.ExitCode -ne 0 -and $env:PR_NUMBER -match '^[0-9]+$')")
        fallback_fetch = stage_job.index('"refs/pull/')
        fetch_failure = stage_job.index('if ($fetchResult.ExitCode -ne 0) { throw')
        fetch_head_read = stage_job.index("$fetchHeadResult = Invoke-GitQuiet")
        fetch_head_check = stage_job.index("if ($fetchHeadResult.ExitCode -ne 0 -or $fetchedSha -cne $env:SOURCE_SHA)")
        checkout = stage_job.index("$checkoutResult = Invoke-GitQuiet")
        actual_head_read = stage_job.index("$headResult = Invoke-GitQuiet")
        actual_head_check = stage_job.index("if ($checkoutResult.ExitCode -ne 0 -or $headResult.ExitCode -ne 0 -or $actual -cne $env:SOURCE_SHA)")
        verified = stage_job.index('Write-Host "Verified exact source SHA: $actual"')
        self.assertLess(sha_guard, direct_fetch)
        self.assertLess(direct_fetch, fallback_condition)
        self.assertLess(fallback_condition, fallback_fetch)
        self.assertLess(fallback_fetch, fetch_failure)
        self.assertLess(fetch_failure, fetch_head_read)
        self.assertLess(fetch_head_read, fetch_head_check)
        self.assertLess(fetch_head_check, checkout)
        self.assertLess(checkout, actual_head_read)
        self.assertLess(actual_head_read, actual_head_check)
        self.assertLess(actual_head_check, verified)

        lab = WORKFLOW
        fixture_binding = "FIXTURE_PR_NUMBER: " + "$" + "{{ github.event.pull_request.number || '' }}"
        self.assertIn(fixture_binding, lab)
        self.assertIn('[[ "$FIXTURE_SHA" =~ ^[0-9a-f]{40}$ ]]', lab)
        self.assertIn('refs/pull/$FIXTURE_PR_NUMBER/head', lab)
        fixture_helper_match = re.search(
            r"(?ms)^          fetch_exact_fixture\(\) \{\n.*?^          \}\n", lab
        )
        self.assertIsNotNone(fixture_helper_match)
        fixture_helper = fixture_helper_match.group(0)
        self.assertLess(fixture_helper.index("rev-parse FETCH_HEAD"), fixture_helper.index("checkout --quiet --detach"))
        self.assertLess(fixture_helper.index("checkout --quiet --detach"), fixture_helper.index("rev-parse HEAD"))
        self.assertIn('Verified exact fixture SHA: %s', fixture_helper)
        self.assertNotIn("FIXTURE_REF", lab)

    def test_codeql_scans_fork_prs_without_uploading_fork_results(self):
        codeql = WORKFLOWS["codeql.yml"]
        self.assertIn("upload: ${{", codeql)
        self.assertIn("'never'", codeql)
        self.assertIn("github.event.pull_request.head.repo.full_name != github.repository", codeql)
        self.assertIn("github/codeql-action/analyze@", codeql)

    def test_native_process_monitor_uses_windows_process_start_timestamps(self):
        script = (HERE / "windows_install_update.ps1").read_text(encoding="utf-8")
        for required in (
            "Register-CimIndicationEvent",
            "Win32_ProcessStartTrace",
            "TIME_CREATED",
            "FromFileTimeUtc",
            "Assert-CoreStartDecisionVectors",
            "Get-CoreStartDecision -ProcessName",
        ):
            with self.subTest(required=required):
                self.assertIn(required, script)
        monitor = script.index("Register-CimIndicationEvent")
        first_install = script.index("$install258 = Invoke-CvrInstaller")
        self.assertLess(monitor, first_install)



    def test_smoke_runs_functional_recovery_after_candidate_exercise(self):
        script = (HERE / "windows_install_update.ps1").read_text(encoding="utf-8")
        native = (HERE / "windows_native_acceptance.ps1").read_text(encoding="utf-8")
        exercise = script.index("Invoke-NativePhase -Phase exercise")
        recovery_install = script.index("$installRecovered = Invoke-CvrInstaller -Version '2.5.8'")
        recovery_phase = script.index("Invoke-NativePhase -Phase recovery", recovery_install)
        self.assertLess(exercise, recovery_install)
        self.assertLess(recovery_install, recovery_phase)
        self.assertIn("get_profiles", native)
        self.assertIn("read_profile_file", native)
        self.assertIn("Assert-FixtureNodeSelection", native)
        self.assertIn("Get-RuntimeYaml", native)


    def test_rc11_stage_manifest_is_exact_sha_gated_and_read_back(self):
        workflow = WORKFLOWS["test.yml"]
        stage_job = workflow.split("\n  rc11-stage-contract:\n", 1)[1].split(
            "\n  cvr-2-5-10-package:\n", 1
        )[0]
        self.assertIn("SOURCE_SHA", stage_job)
        self.assertIn("$actual -cne $env:SOURCE_SHA", stage_job)
        self.assertIn("test_rc11_stage_manifest.ps1", stage_job)
        self.assertNotIn("upload-artifact", stage_job)
        self.assertNotIn("actions/cache", stage_job)
        packager = (HERE / "rc11_stage_package.py").read_text(encoding="utf-8")
        self.assertIn('"tools/network-lab/windows_idle_capture_operator.ps1"', packager)
        stage_fixture = (HERE / "test_rc11_stage_manifest.ps1").read_text(encoding="utf-8")
        manifest_fixture = (HERE / "test_rc11_manifest_assembly.py").read_text(encoding="utf-8")
        self.assertIn("test_rc11_manifest_assembly.py", stage_fixture)
        self.assertIn("STCVRC_RC11_MANIFEST_GENERATOR_BEGIN", workflow)
        self.assertIn("STCVRC_RC11_MANIFEST_GENERATOR_END", workflow)
        self.assertIn("permissions:\n      contents: read", stage_job)
        self.assertIn("-CaseId 'synthetic-output-error'", stage_fixture)
        self.assertIn("-CaseId 'synthetic-pipe-drain'", stage_fixture)
        self.assertIn("$remainingWaitMilliseconds -gt 0", stage_fixture)
        self.assertNotIn("GITHUB_TOKEN", manifest_fixture)
        self.assertNotIn("gh release", manifest_fixture.lower())
        self.assertIn("Swapped Service IPC archive digest was accepted", manifest_fixture)
        self.assertIn("timeout=30", manifest_fixture)
        self.assertIn("tools/network-lab/windows_idle_capture_operator.ps1", stage_fixture)
        self.assertIn("blocked until #86 provides", packager)
        assembly = workflow.split("\n  assemble-draft-rc:\n", 1)[1].split(
            "\n  test-module:\n", 1
        )[0]
        self.assertIn('ipc_tag, commit = expected_ipc[version]', assembly)
        self.assertIn('assert license["archive"] == update_ipc_asset', assembly)
        needs = assembly.split("    needs:\n", 1)[1].split("    runs-on:", 1)[0]
        self.assertIn("      - rc11-stage-contract\n", needs)
        self.assertLess(assembly.index("check-source"), assembly.index('bash "$recipe/tools/source-build/ci.sh"'))
        self.assertLess(assembly.index("RC11-WINDOWS-STAGE.zip"), assembly.index("Create and read back the draft RC release"))
        self.assertIn('"preflightStage": stage_record', assembly)
        self.assertIn("source-manifest.json", assembly)
        self.assertIn("max_bytes=268435456", assembly)
        self.assertIn("All eight assets matched exact byte readback.", assembly)
        self.assertIn("github.event_name == 'workflow_dispatch'", assembly)
        self.assertIn("github.ref == 'refs/heads/main'", assembly)
        source_list = packager.split("SOURCE_FILES = (", 1)[1].split(")", 1)[0]
        self.assertEqual(source_list.count('"tools/network-lab/'), 16)
        self.assertIn("windows_idle_service_state.ps1", source_list)
        self.assertIn("windows_native_waits.ps1", source_list)
        self.assertIn("windows_idle_runtime_probes.ps1", source_list)
        self.assertNotIn("idle-target-candidate-traffic.md", packager)
        for module, version in {
            "github.com/gobwas/ws": "v1.5.0",
            "github.com/insomniacslk/dhcp": "v0.0.0-20260719225207-c76316d4aa82",
            "golang.org/x/crypto": "v0.60.0",
            "golang.org/x/net": "v0.64.0",
            "golang.org/x/sync": "v0.25.0",
            "golang.org/x/sys": "v0.50.0",
            "golang.org/x/term": "v0.48.0",
            "golang.org/x/text": "v0.44.0",
            "golang.org/x/tools": "v0.52.0",
            "golang.org/x/mod": "v0.42.0",
            "golang.org/x/telemetry": "v0.0.0-20261009151841-97e8ea77aa2a",
        }.items():
            self.assertIn(f'"{module}": "{version}"', packager)
        self.assertGreaterEqual(workflow.count("'windows_idle_runtime_probes.ps1'"), 2)
        windows_job = workflow.split("\n  cvr-windows-payload:\n", 1)[1].split("\n  assemble-draft-rc:\n", 1)[0]
        self.assertLess(windows_job.index("Verify and extract pinned CVR installers"), windows_job.index("Package protected stage for native idle transaction"))
        self.assertLess(windows_job.index("Package protected stage for native idle transaction"), windows_job.index("Install, native acceptance, then recover to 2.5.8"))
        self.assertIn("steps.stage.outcome == 'success'", windows_job)
        self.assertIn("CVR_258_SERVICE_INSTALL_HELPER_PATH=", windows_job)
        self.assertIn("CVR_2510_SERVICE_INSTALL_HELPER_PATH=", windows_job)
        self.assertIn("--recovery-ipc-archive", assembly)
        self.assertIn("--update-ipc-archive", assembly)
        self.assertIn("ZIP_STORED", assembly)
        self.assertIn("1980, 1, 1, 0, 0, 0", assembly)


if __name__ == "__main__":
    unittest.main()
