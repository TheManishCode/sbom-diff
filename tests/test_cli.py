"""Exercise the installed command and its output from outside the source tree."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


def test_the_installed_command_writes_sarif_before_exiting_on_a_violation(tmp_path):
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    run = subprocess.run(
        [executable, "before.json", "after.json", "--sarif", "results.sarif"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 1, run.stderr
    assert "VIOLATION no-removals: pyyaml" in run.stderr
    document = json.loads((tmp_path / "results.sarif").read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    (result,) = document["runs"][0]["results"]
    assert result["ruleId"] == "no-removals"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "after.json"


def test_input_and_output_errors_return_two_without_a_traceback(tmp_path):
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    invalid = tmp_path / "array.json"
    invalid.write_text("[]", encoding="utf-8")
    before, after = FIXTURES / "before.json", FIXTURES / "after.json"
    for args, message in (
        ([str(invalid), str(after)], "root must be an object"),
        ([str(before), str(after), "--sarif", str(tmp_path / "missing" / "report.sarif")], "cannot write SARIF"),
    ):
        run = subprocess.run([executable, *args], cwd=tmp_path, capture_output=True, text=True, check=False)
        assert run.returncode == 2, run.stderr
        assert message in run.stderr
        assert "Traceback" not in run.stderr


def test_sarif_cannot_overwrite_an_input_sbom(tmp_path):
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    before, after = tmp_path / "before.json", tmp_path / "after.json"
    shutil.copyfile(FIXTURES / before.name, before)
    shutil.copyfile(FIXTURES / after.name, after)
    alias = tmp_path / "alias.sarif"
    alias.hardlink_to(after)
    for output in (before, after, alias):
        run = subprocess.run(
            [executable, str(before), str(after), "--sarif", str(output)],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )
        assert run.returncode == 2, run.stderr
        assert "cannot overwrite an input SBOM" in run.stderr
    assert before.read_bytes() == (FIXTURES / before.name).read_bytes()
    assert after.read_bytes() == (FIXTURES / after.name).read_bytes()


def test_json_mode_is_machine_readable_even_when_sarif_and_policy_failure_coexist(tmp_path):
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    sarif = tmp_path / "policy.sarif"
    run = subprocess.run(
        [
            executable,
            str(FIXTURES / "before.json"),
            str(FIXTURES / "after.json"),
            "--format",
            "json",
            "--sarif",
            str(sarif),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 1, run.stderr
    report = json.loads(run.stdout)
    assert report["schema_version"] == 2
    assert report["summary"] == {
        "added": 1,
        "removed": 1,
        "changed": 2,
        "downgraded": 0,
        "unordered": 0,
        "licence_changed": 0,
    }
    assert report["licence_changed"] == []
    assert [row["name"] for row in report["added"]] == ["cryptography"]
    assert [row["name"] for row in report["removed"]] == ["pyyaml"]
    assert [row["ordering"] for row in report["changed"]] == ["upgrade", "upgrade"]
    assert report["violations"] == [{"rule": "no-removals", "detail": "pyyaml"}]
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
