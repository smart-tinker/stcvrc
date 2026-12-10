import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class DistributionAuditContractTests(unittest.TestCase):
    def test_manifest_pins_each_binary_to_fresh_source_and_build_inputs(self):
        path = ROOT / "docs" / "license-provenance.json"
        self.assertTrue(path.is_file(), "distribution provenance manifest is missing")
        manifest = json.loads(path.read_text(encoding="utf-8"))
        variants = {item["id"]: item for item in manifest["variants"]}
        expected = {
            "accepted-1.19.29": {
                "release_tag": "v1.19.29-stcvrc.1",
                "asset_sha256": "71195c943be67017c5646ea2021734bc122fa83c58a408ab6713a2b25cb6b62b",
                "source_commit": "7b93ba0e1439e7f27629743bed550d99e7f9c9a4",
                "upstream_commit": "e26714a181ac0e2fa803453c0a8e9a9ce94e31cb",
                "go_version": "1.26.5",
                "go_sha256": "5c2c3b16caefa1d968a94c1daca04a7ca301a496d9b086e17ad77bb81393f053",
            },
            "candidate-1.19.33-rc.2": {
                "release_tag": "stcvrc-1.19.33-rc.2",
                "asset_sha256": "6a35ab8e2db4c0171f74563aded55949d10a3dcc5ad9c1c1b5e155ab2a2986c7",
                "source_commit": "d888dfad5e785217778bb7515c931840d5307dd4",
                "upstream_commit": "3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8",
                "go_version": "1.26.10",
                "go_sha256": "ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5",
            },
            "candidate-1.19.33-mit-lzo": {
                "distribution_status": "draft-prerelease",
                "release_id": 442680453,
                "release_tag": "stcvrc-1.19.33-rc.7",
                "asset_sha256": "d72784d98a44b90e561c701589c50f53074958d7cef656607ee5be1143b36c87",
                "source_commit": "086a62c3ce9a77f650786ae2eae92b68909d49e1",
                "upstream_commit": "3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8",
                "go_version": "1.26.11",
                "go_sha256": "9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec",
            },
            "candidate-1.19.33-rc.9": {
                "release_tag": "stcvrc-1.19.33-rc.9",
                "asset_sha256": "1e8648cf8a53a96697bfda5a53bbf3393a042430f5ec4e963c8f19dc83a5523e",
                "source_commit": "a884ad53a3999dd35acab979e0bb040c47f6dbc9",
                "upstream_commit": "3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8",
                "go_version": "1.26.11",
                "go_sha256": "71ae086f0137e665f855a811cc119152b6a783e0bbc1b906e709f46d80141eb0",
            },
        }
        self.assertEqual(set(variants), set(expected))
        self.assertEqual(manifest["scope"], "core-binaries-only")
        for key, fields in expected.items():
            item = variants[key]
            for field, value in fields.items():
                self.assertEqual(item[field], value, f"{key}.{field}")
            self.assertEqual(item["build"]["source"], "fresh-checkout")
            self.assertEqual(item["build"]["target"], "windows/amd64")
            self.assertEqual(item["build"]["tags"], ["with_gvisor"])
            self.assertEqual(item["build"]["cgo_enabled"], 0)

    def test_mit_lzo_candidate_records_two_identical_fresh_builds(self):
        manifest = json.loads((ROOT / "docs" / "license-provenance.json").read_text(encoding="utf-8"))
        candidate = next(item for item in manifest["variants"] if item["id"] == "candidate-1.19.33-mit-lzo")
        self.assertEqual(
            candidate["fresh_build_evidence"],
            {
                "sha256": "d72784d98a44b90e561c701589c50f53074958d7cef656607ee5be1143b36c87",
                "runs": [
                    "https://github.com/smart-tinker/stcvrc/actions/runs/43016768459",
                    "https://github.com/smart-tinker/stcvrc/actions/runs/43057665817",
                ],
            },
        )

    def test_required_license_job_collects_the_actual_fresh_build_graph(self):
        workflow = (ROOT / ".github/workflows/test.yml").read_text(encoding="utf-8")
        job = workflow.split("\n  license-audit:\n", 1)[1]
        builder = (ROOT / "tools/source-build/ci.sh").read_text(encoding="utf-8")
        collector = (ROOT / "tools/source-build/collect.sh").read_text(encoding="utf-8")
        build_step = job.split(
            "\n      - name: Build exact source and test actual module graph\n", 1
        )[1].split("\n      - name: Collect exact source-built license package\n", 1)[0]
        collect_step = job.split(
            "\n      - name: Collect exact source-built license package\n", 1
        )[1].split("\n      - name: Remove disposable source, compiler and build directories\n", 1)[0]
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertIn("runs-on: ubuntu-24.04", job)
        self.assertNotRegex(job, r"(?m)^    permissions:")
        self.assertIn('bash "$recipe/tools/source-build/ci.sh"', build_step)
        self.assertNotIn("GH_TOKEN:", build_step)
        self.assertIn("GH_TOKEN: ${{ github.token }}", collect_step)
        self.assertIn('helper="$recipe/tools/source-build/collect.sh"', collect_step)
        self.assertIn('bash "$helper"', collect_step)
        self.assertNotIn('python "$recipe/tools/license-audit/collect.py" --build-root "$root"', builder)
        self.assertIn('python "$recipe/tools/license-audit/collect.py" --build-root "$root"', collector)
        self.assertIn('go test -tags=with_gvisor -count=1 -timeout=240s github.com/easytier/easytier/easytier-go/...', builder)
        self.assertIn('govulncheck -tags=with_gvisor ./...', builder)
        self.assertNotIn("GH_TOKEN", builder)
        for forbidden in ("actions/upload-artifact", "actions/cache", "secrets.", "releases/download"):
            self.assertNotIn(forbidden, job)
        self.assertIn("tools/license-audit/**", workflow)

    def test_active_go_toolchains_pin_1_26_12_and_preserve_rc7_rebuild(self):
        workflow = (ROOT / ".github/workflows/test.yml").read_text(encoding="utf-8")
        active_url = "https://go.dev/dl/go1.26.12.linux-amd64.tar.gz"
        active_sha = "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
        old_url = "https://go.dev/dl/go1.26.11.linux-amd64.tar.gz"
        old_sha = "9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec"
        self.assertEqual(workflow.count(active_url), 4)
        self.assertEqual(workflow.count(active_sha), 4)
        self.assertEqual(workflow.count(old_url), 1)
        self.assertEqual(workflow.count(old_sha), 1)
        historical = workflow.split(
            "      - name: Build fresh MIT-LZO source and verify the official installer pair\n", 1
        )[1].split("\n      - name:", 1)[0]
        self.assertIn(old_url, historical)
        self.assertIn(old_sha, historical)

        builder = (ROOT / "tools/source-build/ci.sh").read_text(encoding="utf-8")
        self.assertIn("go1.26.12.linux-amd64.tar.gz", builder)
        self.assertIn("go1.26.12.windows-amd64.zip", builder)
        self.assertIn(active_sha, builder)
        self.assertIn("9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4", builder)
        self.assertIn("go version go1.26.12 $host/amd64", builder)
        self.assertIn('"go_version": "1.26.12"', builder)
        collector = (ROOT / "tools/source-build/collect.sh").read_text(encoding="utf-8")
        self.assertIn("= go1.26.12", collector)

    def test_release_documentation_links_the_audit_record(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/license-audit.md", readme)

    def test_license_audit_docs_trigger_source_checks(self):
        workflow = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        for path in ("README.md", "docs/license-audit.md", "docs/license-provenance.json", "docs/third-party-notices.md", "candidates/v1.19.33-20261022/**"):
            self.assertIn(
                f"      - {path}",
                workflow,
                f"{path} must remain in push filters; all pull requests run",
            )


    def test_draft_rc7_mit_lzo_candidate_pins_exact_source_and_build(self):
        manifest = json.loads((ROOT / "docs" / "license-provenance.json").read_text(encoding="utf-8"))
        candidate = {item["id"]: item for item in manifest["variants"]}["candidate-1.19.33-mit-lzo"]
        self.assertEqual(candidate["distribution_status"], "draft-prerelease")
        self.assertEqual(candidate["source_commit"], "086a62c3ce9a77f650786ae2eae92b68909d49e1")
        self.assertEqual(candidate["upstream_commit"], "3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8")
        self.assertEqual(candidate["go_version"], "1.26.11")
        self.assertEqual(candidate["go_sha256"], "9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec")
        self.assertEqual(candidate["build"]["source"], "fresh-checkout")
        self.assertEqual(candidate["build"]["target"], "windows/amd64")
        self.assertEqual(candidate["build"]["version"], "1.19.33-STCVRC-candidate-mit-lzo-20261111")
        self.assertEqual(candidate["build"]["build_time"], "2026-11-11T00:00:00Z")
        self.assertEqual(candidate["lzo_decoder"], {
            "module": "github.com/anchore/go-lzo",
            "version": "v0.1.1",
            "go_sum": "h1:IwL/fvkdtlIrYIXck6WxZ3nb8WjjHziYYmGxlooyOnM=",
            "license": "MIT",
            "license_url": "https://github.com/anchore/go-lzo/blob/v0.1.1/LICENSE",
        })
        self.assertEqual(candidate["asset_sha256"], "d72784d98a44b90e561c701589c50f53074958d7cef656607ee5be1143b36c87")
        self.assertEqual(candidate["release_id"], 442680453)
        self.assertEqual(candidate["release_assets"], [
            {"name": "RC-MANIFEST.json", "sha256": "ef81b3f7577ecb681dca400c633d27ca5901fba21d02fdc0548c8ae0c3e22d1f"},
            {"name": "verge-mihomo.exe", "sha256": "d72784d98a44b90e561c701589c50f53074958d7cef656607ee5be1143b36c87"},
        ])
        self.assertEqual(candidate["release_tag"], "stcvrc-1.19.33-rc.7")


    def test_public_notice_includes_mit_lzo_and_pinned_chacha_source(self):
        path = ROOT / "docs" / "third-party-notices.md"
        self.assertTrue(path.is_file(), "public third-party notice file is missing")
        notices = path.read_text(encoding="utf-8")
        lzo_section = notices.split("## github.com/anchore/go-lzo v0.1.1", 1)[1]
        lzo_section = lzo_section.split("\n## github.com/metacubex/chacha", 1)[0]
        self.assertIn("https://github.com/anchore/go-lzo/blob/v0.1.1/LICENSE", lzo_section)
        fence = chr(96) * 3 + "text\n"
        license_text = lzo_section.split(fence, 1)[1].split("\n" + chr(96) * 3, 1)[0]
        self.assertEqual(
            license_text,
            """MIT License

Copyright (c) 2025 Anchore, Inc

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.""",
        )
        chacha_section = notices.split("## github.com/metacubex/chacha v0.1.6-0.20250812085457-7b981d42c3ba", 1)[1]
        chacha_section = chacha_section.split("\n## MetaCubeX source license evidence", 1)[0]
        self.assertIn("https://github.com/MetaCubeX/chacha/commit/7b981d42c3baca5a004e7b0ecfb9b67ee20e583a", chacha_section)
        self.assertIn("does not change it or establish overall legal compliance", chacha_section)
        fence = chr(96) * 3 + "text\n"
        license_text = chacha_section.split(fence, 1)[1].split("\n" + chr(96) * 3, 1)[0]
        self.assertEqual(
            license_text,
            """MIT License

Copyright (c) 2016 Andreas Auernhammer
Copyright (c) 2025 MetaCubex

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.""",
        )
        self.assertNotIn("scanner still reports", chacha_section)

    def test_codeql_disables_overlay_and_dependency_cache(self):
        codeql = (ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
        self.assertIn("CODEQL_OVERLAY_DATABASE_MODE: none", codeql)
        self.assertIn("dependency-caching: false", codeql)
        self.assertNotIn("actions/cache", codeql)


    def test_rc7_mit_lzo_manifest_maps_exact_upstream_source_delta(self):
        manifest = json.loads((ROOT / "docs" / "license-provenance.json").read_text(encoding="utf-8"))
        candidate = {item["id"]: item for item in manifest["variants"]}["candidate-1.19.33-mit-lzo"]
        expected = {
            "adapter/outbound/openvpn.go",
            "adapter/outbound/openvpn_keepalive_test.go",
            "adapter/outboundgroup/urltest.go",
            "adapter/outboundgroup/urltest_test.go",
            "go.mod",
            "go.sum",
            "transport/openvpn/client.go",
            "transport/openvpn/control.go",
            "transport/openvpn/keepalive.go",
            "transport/openvpn/keepalive_lzo_test.go",
            "transport/openvpn/keepalive_test.go",
            "transport/openvpn/lzo.go",
            "transport/openvpn/lzo_test.go",
            "transport/openvpn/push.go",
            "transport/openvpn/push_keepalive_test.go",
            "transport/openvpn/push_retry_test.go",
            "transport/openvpn/rekey_test.go",
        }
        self.assertEqual(set(candidate["upstream_delta_blobs"]), expected)
        for path, blob_sha in candidate["upstream_delta_blobs"].items():
            self.assertRegex(blob_sha, r"^[0-9a-f]{40}$", path)



    def test_mit_lzo_provenance_tracks_current_rc7_draft_assets(self):
        manifest = json.loads((ROOT / "docs" / "license-provenance.json").read_text(encoding="utf-8"))
        candidate = {item["id"]: item for item in manifest["variants"]}["candidate-1.19.33-mit-lzo"]
        self.assertEqual(candidate["release_tag"], "stcvrc-1.19.33-rc.7")
        self.assertEqual(candidate["release_id"], 442680453)
        assets = {item["name"]: item["sha256"] for item in candidate["release_assets"]}
        self.assertEqual(
            assets,
            {
                "RC-MANIFEST.json": "ef81b3f7577ecb681dca400c633d27ca5901fba21d02fdc0548c8ae0c3e22d1f",
                "verge-mihomo.exe": "d72784d98a44b90e561c701589c50f53074958d7cef656607ee5be1143b36c87",
            },
        )

    def test_candidate_source_manifest_matches_the_pinned_binary_provenance(self):
        provenance = json.loads((ROOT / "docs" / "license-provenance.json").read_text(encoding="utf-8"))
        candidate = {item["id"]: item for item in provenance["variants"]}["candidate-1.19.33-mit-lzo"]
        path = ROOT / "candidates" / "v1.19.33-20261022" / "source.json"
        self.assertTrue(path.is_file(), "public candidate source manifest is missing")
        source = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(source["source"]["commit"], candidate["source_commit"])
        self.assertEqual(source["source"]["upstream_tag"], candidate["upstream_tag"])
        self.assertEqual(source["source"]["upstream_commit"], candidate["upstream_commit"])
        self.assertEqual(source["source"]["upstream_delta_blobs"], candidate["upstream_delta_blobs"])
        self.assertEqual(source["binary"]["sha256"], candidate["asset_sha256"])
        self.assertEqual(source["toolchain"]["go_version"], candidate["go_version"])
        self.assertEqual(source["toolchain"]["archive_sha256"], candidate["go_sha256"])
        self.assertEqual(source["binary"]["release_tag"], candidate["release_tag"])
        self.assertEqual(source["binary"]["release_id"], candidate["release_id"])
        self.assertEqual(source["binary"]["manifest_sha256"], candidate["release_assets"][0]["sha256"])


    def test_candidate_build_pins_chacha_to_license_bearing_commit(self):
        evidence_path = ROOT / "tools" / "license-audit" / "fixtures" / "expected-rc7-sources.json"
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))["chacha_mit_evidence"]
        self.assertEqual(evidence["version"], "v0.1.6-0.20250812085457-7b981d42c3ba")
        self.assertEqual(evidence["pinned_source_revision"], "7b981d42c3baca5a004e7b0ecfb9b67ee20e583a")
        self.assertEqual(evidence["license_source_revision"], "7b981d42c3baca5a004e7b0ecfb9b67ee20e583a")

        builder = (ROOT / "tools" / "source-build" / "ci.sh").read_text(encoding="utf-8")
        self.assertIn('chacha_version="v0.1.6-0.20250812085457-7b981d42c3ba"', builder)
        self.assertIn('go mod edit -modfile=.ci-build.mod -require="github.com/metacubex/chacha@$chacha_version"', builder)
        download = builder.split("go mod download", 1)[1].split("GOFLAGS=", 1)[0]
        self.assertIn('"github.com/metacubex/chacha@$chacha_version"', download)
        self.assertIn('grep -Fqx "github.com/metacubex/chacha $chacha_version" "$root/output/modules.txt"', builder)
        self.assertIn('"modsum_sha256": digest(modsum)', builder)


    def test_next_draft_rc_uses_fresh_rc11_tag_and_matching_core_version(self):
        workflow = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        assembler = workflow.split("\n  assemble-draft-rc:\n", 1)[1].split("\n  test-module:\n", 1)[0]
        builder = (ROOT / "tools" / "source-build" / "ci.sh").read_text(encoding="utf-8")

        self.assertIn("tag=stcvrc-1.19.33-rc.11", assembler)
        self.assertIn("STCVRC 1.19.33 RC11", assembler)
        self.assertNotIn("rc.8", assembler)
        self.assertIn("version=1.19.33-STCVRC-rc.11", builder)
        self.assertIn('"version": "1.19.33-STCVRC-rc.11"', builder)
        self.assertIn('assert build["core_source_commit"] == "a884ad53a3999dd35acab979e0bb040c47f6dbc9"', assembler)
        self.assertIn('"selected_dependency_versions"] ==', assembler)


    def test_current_rc9_packet_is_in_the_provenance_record(self):
        provenance = json.loads(
            (ROOT / "docs" / "license-provenance.json").read_text(encoding="utf-8")
        )
        variants = {item["id"]: item for item in provenance["variants"]}
        rc9 = variants["candidate-1.19.33-rc.9"]
        self.assertEqual(rc9["distribution_status"], "draft-prerelease")
        self.assertEqual(rc9["release_id"], 446278043)
        self.assertEqual(rc9["release_tag"], "stcvrc-1.19.33-rc.9")
        self.assertEqual(rc9["tag_ref_status"], "absent while draft (checked 2026-11-15)")
        self.assertEqual(rc9["release_assembly_run"], "https://github.com/smart-tinker/stcvrc/actions/runs/43743504334")
        self.assertEqual(rc9["main_commit"], "3d3b0ec8ee1f11086277eec5f57436c0d9446d01")
        self.assertEqual(rc9["core_source_commit"], "a884ad53a3999dd35acab979e0bb040c47f6dbc9")
        self.assertEqual(rc9["upstream_commit"], "3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8")
        self.assertEqual(rc9["easytier_source_commit"], "3463190838eb642ba8324c6a4011acdea52495a8")
        self.assertEqual(rc9["asset_sha256"], "1e8648cf8a53a96697bfda5a53bbf3393a042430f5ec4e963c8f19dc83a5523e")
        self.assertEqual(rc9["wasm_sha256"], "e6e817db48cfd817026ba3c2adf24ed90a44e262fa8e00b58e2519a508cb6441")
        self.assertEqual(
            {item["name"]: item["sha256"] for item in rc9["release_assets"]},
            {
                "LICENSE": "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
                "RC-MANIFEST.json": "4ea1d6d3944388df416b43af0a6d81f2cfee197b29188805acc384289b83eb15",
                "SHA256SUMS": "b6b8a368aee8cc19be1ca08835f8f1dd3f13cc2947d5efba91a48d22c6114dbe",
                "SOURCE-BUILD.json": "f2d96b385f057e7b941868391367ca176f37a7076cc5446ba6f16396645300dd",
                "THIRD-PARTY-NOTICES.txt": "1573b3d8a1074aa273c1d33e5aafe2e66b61dcc54c5eb290375ea0df89f02a7f",
                "THIRD-PARTY-SOURCES.json": "63c786ee6b8b44c526db77cf19e10654ecf8a929e0f0e7854b1502fe817bd2db",
                "verge-mihomo.exe": "1e8648cf8a53a96697bfda5a53bbf3393a042430f5ec4e963c8f19dc83a5523e",
            },
        )
        self.assertEqual(
            rc9["lzo_decoder"],
            {
                "module": "github.com/anchore/go-lzo",
                "version": "v0.1.1",
                "license": "MIT",
                "license_url": "https://github.com/anchore/go-lzo/blob/v0.1.1/LICENSE",
            },
        )
        self.assertEqual(
            rc9["chacha"],
            {
                "module": "github.com/metacubex/chacha",
                "version": "v0.1.6-0.20250812085457-7b981d42c3ba",
                "source_commit": "7b981d42c3baca5a004e7b0ecfb9b67ee20e583a",
                "license": "MIT",
                "license_url": "https://github.com/MetaCubeX/chacha/commit/7b981d42c3baca5a004e7b0ecfb9b67ee20e583a",
            },
        )
        self.assertEqual(
            rc9["easytier_license_inventory"],
            {
                "go_module": "LGPL-3.0",
                "rust_crates": [
                    "easytier-core: LGPL-3.0-only",
                    "easytier-proto: LGPL-3.0-only",
                ],
                "source_commit": "3463190838eb642ba8324c6a4011acdea52495a8",
            },
        )
        audit = (ROOT / "docs" / "license-audit.md").read_text(encoding="utf-8")
        release = (ROOT / "docs" / "RELEASING.md").read_text(encoding="utf-8")
        self.assertIn("RC9", audit)
        self.assertIn("LGPL-3.0", audit)
        self.assertIn("Owner accepted retaining this exact RC9 packet in the unpublished draft only", audit)
        self.assertIn("This approval neither authorizes publication nor declares legal compliance", audit)
        self.assertIn("Historical releases retain an unverified EasyTier source-to-WASM mapping", audit)
        self.assertIn("stcvrc-1.19.33-rc.9", release)
        self.assertIn("43743504334", release)
        self.assertNotIn("Fresh RC8 inputs", audit)
        self.assertNotIn("targets a new `stcvrc-1.19.33-rc.8` draft", audit)


if __name__ == "__main__":
    unittest.main()
