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
    assert report["schema_version"] == 4
    assert report["summary"] == {
        "added": 1,
        "removed": 1,
        "changed": 2,
        "downgraded": 0,
        "unordered": 0,
        "licence_changed": 0,
        "digest_changed": 0,
        "dependency_added": 0,
        "dependency_removed": 0,
    }
    assert report["licence_changed"] == []
    assert [row["name"] for row in report["added"]] == ["cryptography"]
    assert [row["name"] for row in report["removed"]] == ["pyyaml"]
    assert [row["ordering"] for row in report["changed"]] == ["upgrade", "upgrade"]
    assert report["violations"] == [{"rule": "no-removals", "detail": "pyyaml"}]
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"


def _document_with_subject(name, version):
    return {
        "specVersion": "1.5",
        "metadata": {"component": {"name": name, "version": version, "type": "application"}},
        "components": [{"name": "a", "version": "1.0.0", "purl": "pkg:pypi/a@1.0.0"}],
    }


def test_the_subject_line_names_what_each_document_describes(tmp_path, capsys):
    import json

    from sbomdiff.__main__ import main

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(json.dumps(_document_with_subject("shop", "1.2.0")), encoding="utf-8")
    after.write_text(json.dumps(_document_with_subject("shop", "1.3.0")), encoding="utf-8")
    assert main([str(before), str(after)]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "subject   shop 1.2.0 -> shop 1.3.0"


def test_two_documents_about_different_things_are_flagged(tmp_path, capsys):
    import json

    from sbomdiff.__main__ import main

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(json.dumps(_document_with_subject("shop", "1.2.0")), encoding="utf-8")
    after.write_text(json.dumps(_document_with_subject("billing", "1.2.0")), encoding="utf-8")
    assert main([str(before), str(after)]) == 0
    captured = capsys.readouterr()
    assert "WARNING the documents describe different things: shop 1.2.0 and billing 1.2.0" in captured.err
    assert not any(line.startswith("subject") for line in captured.out.splitlines())


def test_the_json_report_carries_the_subjects(tmp_path, capsys):
    import json

    from sbomdiff.__main__ import main

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(json.dumps(_document_with_subject("shop", "1.2.0")), encoding="utf-8")
    after.write_text(json.dumps(_document_with_subject("shop", "1.3.0")), encoding="utf-8")
    assert main([str(before), str(after), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["subject"] == {"before": "shop 1.2.0", "after": "shop 1.3.0"}


def test_a_republished_artifact_gets_a_line_and_a_warning(tmp_path, capsys):
    import json

    from sbomdiff.__main__ import main

    def document(digest):
        return {
            "specVersion": "1.5",
            "components": [
                {
                    "name": "requests",
                    "version": "2.32.3",
                    "purl": "pkg:pypi/requests@2.32.3",
                    "hashes": [{"alg": "SHA-256", "content": digest * 64}],
                }
            ],
        }

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(json.dumps(document("a")), encoding="utf-8")
    after.write_text(json.dumps(document("b")), encoding="utf-8")
    assert main([str(before), str(after)]) == 0
    captured = capsys.readouterr()
    assert "1 digest changed" in captured.out
    assert "digest    requests 2.32.3 SHA-256:aaaaaaaaaaaaaaaa… -> SHA-256:bbbbbbbbbbbbbbbb…" in captured.out
    assert "keeps its version but its digests changed" in captured.err


def test_fail_on_dependency_change_turns_an_edge_into_a_build_failure(tmp_path):
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    components = [
        {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0", "bom-ref": "requests"},
        {"name": "urllib3", "version": "2.0.7", "purl": "pkg:pypi/urllib3@2.0.7", "bom-ref": "urllib3"},
    ]
    (tmp_path / "before.json").write_text(
        json.dumps({"specVersion": "1.5", "components": components}), encoding="utf-8"
    )
    after = {
        "specVersion": "1.5",
        "components": components,
        "dependencies": [{"ref": "requests", "dependsOn": ["urllib3"]}],
    }
    (tmp_path / "after.json").write_text(json.dumps(after), encoding="utf-8")

    def run(*flags):
        return subprocess.run(
            [executable, "before.json", "after.json", *flags],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )

    reported = run()
    assert reported.returncode == 0, reported.stderr
    assert "depends   requests -> urllib3 2.0.7" in reported.stdout
    assert "1 dependency added, 0 removed" in reported.stdout

    failed = run("--fail-on-dependency-change")
    assert failed.returncode == 1
    assert "VIOLATION dependency-changed: requests now depends on urllib3 2.0.7" in failed.stderr

    report = json.loads(run("--format", "json").stdout)
    assert report["dependency_added"] == [
        {
            "source": "pkg:pypi/requests",
            "source_name": "requests",
            "target": "pkg:pypi/urllib3",
            "target_name": "urllib3",
            "target_version": "2.0.7",
        }
    ]


def test_markdown_format_renders_a_review_comment(tmp_path):
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)

    run = subprocess.run(
        [executable, "before.json", "after.json", "--format", "markdown"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 1, run.stderr
    assert run.stdout.startswith("## SBOM diff")
    assert "| upgrade | `requests` | `2.31.0` | `2.32.3` |" in run.stdout
    assert "### Violations" in run.stdout
    assert "- `no-removals`: pyyaml" in run.stdout


def test_an_allowance_file_suppresses_the_named_change_and_the_report_still_shows_it(tmp_path):
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text(
        "remove pkg:pypi/pyyaml  # replaced by a vendored copy, approved 12 Dec\n", encoding="utf-8"
    )

    def run(*flags):
        return subprocess.run(
            [executable, "before.json", "after.json", *flags], cwd=tmp_path, capture_output=True, text=True, check=False
        )

    without = run()
    assert without.returncode == 1 and "VIOLATION no-removals: pyyaml" in without.stderr

    with_allowance = run("--allowances", "allowances.txt")
    assert with_allowance.returncode == 0, with_allowance.stderr
    assert "VIOLATION" not in with_allowance.stderr
    assert "allowed   remove pkg:pypi/pyyaml (replaced by a vendored copy, approved 12 Dec)" in with_allowance.stdout

    report = json.loads(run("--allowances", "allowances.txt", "--format", "json").stdout)
    assert report["allowed"] == [
        {"kind": "remove", "identity": "pkg:pypi/pyyaml", "reason": "replaced by a vendored copy, approved 12 Dec"}
    ]
    assert report["violations"] == []

    markdown = run("--allowances", "allowances.txt", "--format", "markdown").stdout
    assert "### Allowed by the allowance file" in markdown


def test_an_empty_forbidden_licence_is_refused_instead_of_banning_nothing(tmp_path):
    """An empty value is what a shell gives you when the variable behind it was not set. Accepting it builds a policy
    that looks configured and bans nothing, which is worse than failing to start."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)

    run = subprocess.run(
        [executable, "before.json", "after.json", "--forbid-licence", "   "],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 2, run.stdout
    assert "--forbid-licence" in run.stderr


def test_a_negative_max_added_is_refused_rather_than_reported_as_a_limit(tmp_path):
    """`--max-added -1` can only be a mistake, and reporting "1 added, limit is -1" as a policy violation hides it."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)

    run = subprocess.run(
        [executable, "before.json", "after.json", "--max-added", "-1"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 2, run.stdout
    assert "--max-added" in run.stderr


def test_a_document_that_names_its_subject_is_not_diffed_silently_against_one_that_does_not(tmp_path):
    """Half a subject is still a warning: a document that names what it describes next to one that does not may be the
    wrong pair, and a clean result reads as reassurance."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    before = json.loads((FIXTURES / "before.json").read_text(encoding="utf-8"))
    after = json.loads((FIXTURES / "after.json").read_text(encoding="utf-8"))
    # the fixtures carry no metadata at all, so the subject is put on one side only
    after["metadata"] = {"component": {"name": "shop", "version": "1.3.0"}}
    (tmp_path / "before.json").write_text(json.dumps(before), encoding="utf-8")
    (tmp_path / "after.json").write_text(json.dumps(after), encoding="utf-8")

    run = subprocess.run(
        [executable, "before.json", "after.json"], cwd=tmp_path, capture_output=True, text=True, check=False
    )
    assert "WARNING" in run.stderr and "names" in run.stderr, run.stderr


def test_an_allowance_that_matches_nothing_is_reported_as_stale(tmp_path):
    """An allowance that stopped matching is a line to delete; left silent, it accumulates and nobody notices the
    exception it was written for is gone."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\nadd pkg:pypi/never-happened\n", encoding="utf-8")

    run = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "allowances.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert "WARNING" in run.stderr and "pkg:pypi/never-happened" in run.stderr
    assert "pkg:pypi/pyyaml" not in run.stderr  # the one that did cover a change is not stale


def test_a_stale_allowance_can_fail_the_run_when_the_pipeline_asks_it_to(tmp_path):
    """The warning goes to a log nobody reads. A pipeline that keeps its allowances tight needs the line that stopped
    matching to be a failure, or the exception sits there suppressing whatever it matches next."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\nadd pkg:pypi/never-happened\n", encoding="utf-8")

    stale = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "allowances.txt", "--fail-on-stale-allowance"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert stale.returncode == 1, stale.stderr
    assert "pkg:pypi/never-happened" in stale.stderr

    (tmp_path / "tight.txt").write_text("remove pkg:pypi/pyyaml\n", encoding="utf-8")
    tight = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "tight.txt", "--fail-on-stale-allowance"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert tight.returncode == 0, tight.stderr


def test_the_json_report_names_the_allowance_file_it_applied(tmp_path):
    """A JSON artifact outlives the pipeline run; without the file named in it, nobody can tell why a violation is
    absent."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\n", encoding="utf-8")

    def report(*flags):
        run = subprocess.run(
            [executable, "before.json", "after.json", "--format", "json", *flags],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )
        return json.loads(run.stdout)

    assert report("--allowances", "allowances.txt")["allowances_file"] == "allowances.txt"
    assert report()["allowances_file"] is None


def test_the_markdown_comment_names_the_allowance_file_it_applied(tmp_path):
    """The comment is the artifact a reviewer keeps; without the file named in it, the allowances are invisible."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\n", encoding="utf-8")

    run = subprocess.run(
        [executable, "before.json", "after.json", "--format", "markdown", "--allowances", "allowances.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert "allowances: `allowances.txt`" in run.stdout


def test_the_sarif_run_names_the_allowance_file_it_applied(tmp_path):
    """Code scanning keeps the SARIF; if an allowance silenced a violation, the upload should say which file did it."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\n", encoding="utf-8")

    run = subprocess.run(
        [executable, "before.json", "after.json", "--sarif", "out.sarif", "--allowances", "allowances.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    document = json.loads((tmp_path / "out.sarif").read_text(encoding="utf-8"))
    assert document["runs"][0]["properties"]["allowances"] == "allowances.txt"


def test_the_reports_name_the_allowances_that_matched_nothing(tmp_path):
    """A stale allowance is a line to delete, and the warning for it goes to stderr. A review comment and a JSON
    artifact outlive the run and carry no stderr, so a reader of either could not tell that the exception had outlived
    the change it was written for."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\nadd pkg:pypi/never-happened\n", encoding="utf-8")

    report = json.loads(
        subprocess.run(
            [executable, "before.json", "after.json", "--allowances", "allowances.txt", "--format", "json"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        ).stdout
    )
    assert [entry["identity"] for entry in report["stale_allowances"]] == ["pkg:pypi/never-happened"]
    assert [entry["identity"] for entry in report["allowed"]] == ["pkg:pypi/pyyaml"]

    markdown = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "allowances.txt", "--format", "markdown"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    stale_line = next(line for line in markdown.splitlines() if line.startswith("stale allowances:"))
    assert "never-happened" in stale_line
    assert "pyyaml" not in stale_line  # the one that covered a change is not stale


def test_the_sarif_run_records_the_allowances_that_matched_nothing(tmp_path):
    """The SARIF document is what a code-scanning consumer keeps, and it carried the file name but not the lines that
    stopped matching, so the exception nobody uses any more was invisible there."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\nadd pkg:pypi/never-happened\n", encoding="utf-8")

    subprocess.run(
        [executable, "before.json", "after.json", "--sarif", "out.sarif", "--allowances", "allowances.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    document = json.loads((tmp_path / "out.sarif").read_text(encoding="utf-8"))
    assert document["runs"][0]["properties"]["stale_allowances"] == ["add pkg:pypi/never-happened"]


def test_the_text_report_names_the_allowances_that_matched_nothing(tmp_path):
    """The text report is the one a person reads in a terminal, and it listed the allowances that applied but not the
    line that had stopped matching, which only ever reached stderr."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\nadd pkg:pypi/never-happened\n", encoding="utf-8")

    run = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "allowances.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    stale_lines = [line for line in run.stdout.splitlines() if line.startswith("stale")]
    assert len(stale_lines) == 1, run.stdout
    assert "never-happened" in stale_lines[0]
    assert "pyyaml" not in stale_lines[0]  # the one that covered a change is not stale


def test_an_allowance_file_saved_with_a_byte_order_mark_is_read(tmp_path):
    """Editors on Windows write a byte-order mark, and the first line of an allowance file is usually the comment that
    says who approved it: with the mark in front, that comment parsed as an entry and the file was refused."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text(
        "# approved by the security review\nremove pkg:pypi/pyyaml\n", encoding="utf-8-sig"
    )

    run = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "allowances.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert "allowed   remove pkg:pypi/pyyaml" in run.stdout


def test_an_allowance_written_twice_is_refused_with_both_lines(tmp_path):
    """A copied line suppresses nothing extra and hides which of the two a reviewer meant to keep; the file is the
    record of why a change was allowed, so a duplicate is a mistake worth naming."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text(
        "remove pkg:pypi/pyyaml   # the first one\nremove pkg:pypi/pyyaml   # copied by accident\n", encoding="utf-8"
    )

    run = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "allowances.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 2, run.stdout
    assert "line 2" in run.stderr and "line 1" in run.stderr


def test_the_json_says_when_a_stale_allowance_failed_the_run(tmp_path):
    """The exit status is the interface, but a JSON consumer reading `violations: []` next to exit 1 has no way to tell
    why the run failed."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    (tmp_path / "allowances.txt").write_text("remove pkg:pypi/pyyaml\nadd pkg:pypi/never-happened\n", encoding="utf-8")

    run = subprocess.run(
        [
            executable,
            "before.json",
            "after.json",
            "--allowances",
            "allowances.txt",
            "--fail-on-stale-allowance",
            "--format",
            "json",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 1, run.stderr
    assert json.loads(run.stdout)["failed_on_stale_allowance"] is True

    plain = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "allowances.txt", "--format", "json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert json.loads(plain.stdout)["failed_on_stale_allowance"] is False


def test_a_missing_allowances_file_is_named_once(tmp_path, capsys):
    """Both the reader and the command prefixed the message, so the line read "cannot read the allowances: cannot read
    the allowances: ..."."""
    executable = shutil.which("sbom-diff", path=str(Path(sys.executable).parent))
    assert executable is not None, "install the project before running its CLI tests"
    for filename in ("before.json", "after.json"):
        shutil.copyfile(FIXTURES / filename, tmp_path / filename)
    run = subprocess.run(
        [executable, "before.json", "after.json", "--allowances", "missing.txt"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 2, run.stderr
    assert run.stderr.count("cannot read the allowances") == 1, run.stderr
