import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import zipfile
from pathlib import Path

RELEASE_TAG = "stcvrc-1.19.33-rc.11"
IPC_RECOVERY_SHA = "b2a7427d6681c8d3780ab83a73f4dc21da2f22d6"
IPC_UPDATE_SHA = "3ed29700b093190b5e7addcaa892e77f172af544"

def require(condition, message):
    if not condition:
        raise SystemExit(message)

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha256_file(path):
    return sha256_bytes(path.read_bytes())

def extract_generator(workflow_path):
    workflow = workflow_path.read_text(encoding="utf-8")
    begin = "# STCVRC_RC11_MANIFEST_GENERATOR_BEGIN"
    end = "# STCVRC_RC11_MANIFEST_GENERATOR_END"
    require(begin in workflow and end in workflow, "RC11 manifest generator markers are missing.")
    section = workflow.split(begin, 1)[1].split(end, 1)[0]
    command = "python - \"$root\" \"$recipe\" \"$tag\" <<'PY'"
    require(section.count(command) == 1, "RC11 manifest generator command is ambiguous.")
    command_offset = section.index(command)
    body_start = section.index("\n", command_offset) + 1
    body_end = section.index("\n          PY", body_start)
    body = textwrap.dedent(section[body_start:body_end]).strip("\n") + "\n"
    require("source-manifest.json" in body and "RC-MANIFEST.json" in body,
            "RC11 manifest generator body is incomplete.")
    return body

def make_recipe(source_root, synthetic_source, destination, input_bytes):
    shutil.copytree(synthetic_source, destination, ignore=shutil.ignore_patterns(".git"))
    packager = destination / "tools" / "network-lab" / "rc11_stage_package.py"
    packager.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_root / "tools" / "network-lab" / "rc11_stage_package.py", packager)
    inputs_path = destination / "candidates" / "cvr-2.5.10" / "inputs.json"
    inputs_path.parent.mkdir(parents=True, exist_ok=True)
    inputs_path.write_bytes(input_bytes)
    return inputs_path

def make_release_root(destination, build_path, core_path, stage_archive, stage_record, input_path):
    output = destination / "output"
    output.mkdir(parents=True)
    core = destination / "core"
    core.mkdir()
    shutil.copyfile(build_path, output / "build.json")
    shutil.copyfile(core_path, output / "verge-mihomo.exe")
    shutil.copyfile(stage_archive, output / "RC11-WINDOWS-STAGE.zip")
    record = json.loads(stage_record.read_text(encoding="utf-8"))
    record["inputManifestSha256"] = sha256_file(input_path)
    (output / "RC11-WINDOWS-STAGE.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    (output / "THIRD-PARTY-NOTICES.txt").write_text(
        "Synthetic native build notices.\n", encoding="utf-8"
    )
    (output / "THIRD-PARTY-SOURCES.json").write_text(
        '{"schemaVersion":1,"sources":[]}\n', encoding="utf-8"
    )
    (core / "LICENSE").write_text("Synthetic core license.\n", encoding="utf-8")
    return output

def run_generator(script_path, root, recipe, source_root, source_sha, core_sha, wasm_sha):
    environment = os.environ.copy()
    environment.update({
        "HEAD_SHA": source_sha,
        "RUN_ID": "900001",
        "NATIVE_CORE_SHA256": core_sha,
        "NATIVE_WASM_SHA256": wasm_sha,
    })
    try:
        return subprocess.run(
            [sys.executable, str(script_path), str(root), str(recipe), RELEASE_TAG],
            cwd=source_root,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise SystemExit("Synthetic RC11 manifest generator exceeded its 30-second bound.")

def verify_positive(root, source_sha, inputs):
    output = root / "output"
    manifest_path = output / "RC-MANIFEST.json"
    sums_path = output / "SHA256SUMS"
    require(manifest_path.is_file() and sums_path.is_file(),
            "Valid synthetic RC11 manifest was not written.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    build = json.loads((output / "build.json").read_text(encoding="utf-8"))
    stage_record = json.loads((output / "RC11-WINDOWS-STAGE.json").read_text(encoding="utf-8"))
    require(manifest["schemaVersion"] == 3, "RC11 manifest schema changed.")
    require(manifest["releaseTag"] == RELEASE_TAG, "RC11 release tag was replaced during IPC checks.")
    require(manifest["workflowHeadSha"] == source_sha, "RC11 manifest lost its exact source SHA.")
    require(manifest["sourceBuild"]["recipe_commit"] == source_sha,
            "RC11 source build identity was not preserved.")
    build_core = next(item for item in build["artifacts"]
                      if item["name"] == "verge-mihomo.exe" and item["target"] == "windows/amd64")
    require(manifest["core"] == build_core,
            "RC11 manifest lost the built core name, target, size, or digest.")
    require(manifest["preflightStage"] == stage_record,
            "RC11 manifest did not retain the verified stage record.")
    releases = {item["version"]: item for item in inputs["releases"]}
    helpers = {item["version"]: item for item in stage_record["cvrServiceInstallHelpers"]}
    require(set(helpers) == {"2.5.8", "2.5.10"}, "Both staged Service IPC helpers are required.")
    for version, expected_commit in (("2.5.8", IPC_RECOVERY_SHA), ("2.5.10", IPC_UPDATE_SHA)):
        release = releases[version]
        pin = release["serviceInstallHelperProvenance"]
        helper = helpers[version]
        require(pin["sourceCommit"] == expected_commit, "Synthetic IPC source identity changed.")
        require(helper["serviceIpc"]["sourceCommit"] == expected_commit,
                "RC11 manifest helper source identity changed.")
        require(helper["serviceIpc"]["tag"] == pin["tag"] and
                helper["serviceIpc"]["asset"] == pin["asset"] and
                helper["serviceIpc"]["helper"] == pin["helper"],
                "RC11 manifest helper mapping differs from its release pin.")
        require(helper["sha256"] == release["serviceInstallHelperSha256"] == pin["helper"]["sha256"],
                "RC11 manifest helper digest differs from its release pin.")
    license_pin = inputs["serviceIpcLicense"]
    license_record = stage_record["serviceIpcLicense"]
    update_asset = releases["2.5.10"]["serviceInstallHelperProvenance"]["asset"]
    require(license_record["archive"] == update_asset,
            "Service IPC archive identity was not tied to the 2.5.10 pin.")
    require(license_record["sha256"] == license_pin["archiveSha256"],
            "Enclosed Service IPC LICENSE differs from its archive pin.")
    require(license_record["sourceSha256"] == license_pin["sourceSha256"],
            "Normalized Service IPC LICENSE differs from its source pin.")
    with zipfile.ZipFile(output / "RC11-WINDOWS-STAGE.zip") as archive:
        license_bytes = archive.read(license_record["path"])
    require(sha256_bytes(license_bytes) == license_pin["archiveSha256"],
            "Enclosed Service IPC LICENSE bytes differ from their pin.")
    require(sha256_bytes(license_bytes.replace(b"\r\n", b"\n")) == license_pin["sourceSha256"],
            "Normalized Service IPC LICENSE bytes differ from their source pin.")
    require(manifest["files"]["RC11-WINDOWS-STAGE.zip"]["sha256"] ==
            sha256_file(output / "RC11-WINDOWS-STAGE.zip"),
            "RC11 release manifest stage archive digest is wrong.")
    require(manifest["files"]["RC11-WINDOWS-STAGE.zip"]["size"] ==
            (output / "RC11-WINDOWS-STAGE.zip").stat().st_size,
            "RC11 release manifest stage archive size is wrong.")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--synthetic-source", required=True, type=Path)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--build-path", required=True, type=Path)
    parser.add_argument("--inputs-path", required=True, type=Path)
    parser.add_argument("--core-path", required=True, type=Path)
    parser.add_argument("--stage-archive", required=True, type=Path)
    parser.add_argument("--stage-record", required=True, type=Path)
    parser.add_argument("--core-sha", required=True)
    parser.add_argument("--wasm-sha", required=True)
    args = parser.parse_args()
    require(len(args.source_sha) == 40 and all(ch in "0123456789abcdef" for ch in args.source_sha),
            "Synthetic source SHA is invalid.")
    require(len(args.core_sha) == 64 and len(args.wasm_sha) == 64,
            "Synthetic native build digest is invalid.")
    workflow_path = args.source_root / ".github" / "workflows" / "test.yml"
    generator_body = extract_generator(workflow_path)
    with tempfile.TemporaryDirectory(prefix="stcvrc-rc11-manifest-") as temporary:
        temp = Path(temporary)
        generator_path = temp / "manifest-generator.py"
        generator_path.write_text(generator_body, encoding="utf-8")
        positive_recipe = temp / "positive-recipe"
        positive_inputs_path = make_recipe(
            args.source_root, args.synthetic_source, positive_recipe,
            args.inputs_path.read_bytes()
        )
        positive_root = temp / "positive-release"
        make_release_root(
            positive_root, args.build_path, args.core_path, args.stage_archive,
            args.stage_record, positive_inputs_path
        )
        positive_result = run_generator(
            generator_path, positive_root, positive_recipe, args.source_root,
            args.source_sha, args.core_sha, args.wasm_sha
        )
        require(positive_result.returncode == 0,
                "Existing RC11 manifest generator rejected valid synthetic stage metadata.")
        inputs = json.loads(positive_inputs_path.read_text(encoding="utf-8"))
        verify_positive(positive_root, args.source_sha, inputs)

        bad_inputs = json.loads(positive_inputs_path.read_text(encoding="utf-8"))
        releases = {item["version"]: item for item in bad_inputs["releases"]}
        recovery_sha = releases["2.5.8"]["serviceInstallHelperProvenance"]["asset"]["sha256"]
        releases["2.5.10"]["serviceInstallHelperProvenance"]["asset"]["sha256"] = recovery_sha
        bad_inputs_bytes = (json.dumps(bad_inputs, indent=2) + "\n").encode("utf-8")
        bad_recipe = temp / "swapped-recipe"
        bad_inputs_path = make_recipe(
            args.source_root, args.synthetic_source, bad_recipe, bad_inputs_bytes
        )
        bad_root = temp / "swapped-release"
        make_release_root(
            bad_root, args.build_path, args.core_path, args.stage_archive,
            args.stage_record, bad_inputs_path
        )
        bad_result = run_generator(
            generator_path, bad_root, bad_recipe, args.source_root,
            args.source_sha, args.core_sha, args.wasm_sha
        )
        bad_output = bad_root / "output"
        require(bad_result.returncode != 0,
                "Swapped Service IPC archive digest was accepted.")
        require(not (bad_output / "RC-MANIFEST.json").exists() and
                not (bad_output / "SHA256SUMS").exists(),
                "Swapped Service IPC archive digest left a partial release manifest.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
