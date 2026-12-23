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
