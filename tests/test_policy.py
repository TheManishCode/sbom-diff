"""A policy is judged by whether it stops a build, so the exit codes are the tests that matter."""

from pathlib import Path

from sbomdiff.__main__ import main
from sbomdiff.diff import diff_sboms
from sbomdiff.model import parse_sbom
from sbomdiff.policy import LicenceChanges, MaxAdded, NoDowngrades, NoRemovals, Policy, Republished, default_policy

FIXTURES = Path(__file__).parent / "fixtures"


def _document(*components: dict[str, str]) -> dict:
    return {"specVersion": "1.5", "components": list(components)}


def _diff(before: list[dict], after: list[dict]):
    return diff_sboms(parse_sbom(_document(*before)), parse_sbom(_document(*after)))


def test_a_downgrade_is_a_violation_and_nothing_else_is():
    diff = _diff(
        [{"name": "flask", "version": "3.0.0", "purl": "pkg:pypi/flask@3.0.0"}],
        [{"name": "flask", "version": "2.3.3", "purl": "pkg:pypi/flask@2.3.3"}],
    )
    violations = NoDowngrades().check(diff)
    assert [violation.rule for violation in violations] == ["no-downgrades"]
    assert "2.3.3" in violations[0].detail


def test_an_upgrade_is_not_a_violation():
    diff = _diff(
        [{"name": "flask", "version": "2.3.3", "purl": "pkg:pypi/flask@2.3.3"}],
        [{"name": "flask", "version": "3.0.0", "purl": "pkg:pypi/flask@3.0.0"}],
    )
    assert NoDowngrades().check(diff) == []


def test_a_removal_is_reported_with_the_package_name():
    diff = _diff([{"name": "pyyaml", "version": "6.0.1", "purl": "pkg:pypi/pyyaml@6.0.1"}], [])
    assert [violation.detail for violation in NoRemovals().check(diff)] == ["pyyaml"]


def test_the_addition_limit_is_inclusive():
    added = [{"name": f"p{index}", "version": "1.0.0", "purl": f"pkg:pypi/p{index}@1.0.0"} for index in range(3)]
    diff = _diff([], added)
    assert MaxAdded(limit=3).check(diff) == []
    assert len(MaxAdded(limit=2).check(diff)) == 1


def test_a_forbidden_licence_on_a_new_package_is_a_violation():
    diff = _diff(
        [],
        [
            {
                "name": "copyleft",
                "version": "1.0.0",
                "purl": "pkg:pypi/copyleft@1.0.0",
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
            }
        ],
    )
    assert [violation.detail for violation in default_policy().evaluate(diff)] == ["copyleft is GPL-3.0-only"]


def test_the_command_exits_one_when_the_default_policy_is_violated():
    assert main([str(FIXTURES / "before.json"), str(FIXTURES / "after.json")]) == 1


def test_the_command_exits_zero_when_the_policy_passes():
    # The same diff with the removal allowed and nothing else forbidden.
    code = main(
        [
            str(FIXTURES / "before.json"),
            str(FIXTURES / "after.json"),
            "--no-default-policy",
            "--max-added",
            "5",
        ]
    )
    assert code == 0


def test_an_unreadable_document_exits_two_rather_than_one(tmp_path: Path):
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert main([str(broken), str(FIXTURES / "after.json")]) == 2


def test_a_policy_with_no_rules_never_fails():
    diff = _diff([{"name": "a", "version": "2.0.0", "purl": "pkg:pypi/a@2.0.0"}], [])
    assert Policy(rules=()).evaluate(diff) == []


def test_sarif_carries_one_result_per_violation_and_one_rule_per_kind():
    from sbomdiff.sarif import to_sarif

    diff = _diff(
        [
            {"name": "flask", "version": "3.0.0", "purl": "pkg:pypi/flask@3.0.0"},
            {"name": "pyyaml", "version": "6.0.1", "purl": "pkg:pypi/pyyaml@6.0.1"},
        ],
        [{"name": "flask", "version": "2.3.3", "purl": "pkg:pypi/flask@2.3.3"}],
    )
    violations = default_policy().evaluate(diff)
    document = to_sarif(diff, violations, sbom_uri="after.json")
    run = document["runs"][0]
    assert document["version"] == "2.1.0"
    assert len(run["results"]) == len(violations)
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["no-downgrades", "no-removals"]
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "after.json"
    assert run["properties"]["summary"].endswith("1 downgraded)")


def test_a_passing_policy_produces_a_sarif_document_with_no_results():
    from sbomdiff.sarif import to_sarif

    diff = _diff([], [])
    document = to_sarif(diff, [], sbom_uri="after.json")
    assert document["runs"][0]["results"] == []
    assert document["runs"][0]["tool"]["driver"]["rules"] == []


def test_the_cli_adds_custom_forbidden_licences_to_defaults(tmp_path, capsys):
    import json

    before = tmp_path / "before.json"
    before.write_text(json.dumps(_document()), encoding="utf-8")
    after = tmp_path / "after.json"
    components = [
        {
            "name": name,
            "version": "1.0.0",
            "purl": f"pkg:pypi/{name}@1.0.0",
            "licenses": [{"license": {"id": licence}}],
        }
        for name, licence in (("default", "GPL-3.0-only"), ("custom", "SSPL-1.0"))
    ]
    after.write_text(json.dumps(_document(*components)), encoding="utf-8")
    assert main([str(before), str(after), "--forbid-licence", "SSPL-1.0", "--forbid-licence", "GPL-3.0-only"]) == 1
    complaints = capsys.readouterr().err.splitlines()
    assert sorted(complaints) == [
        "VIOLATION no-new-licences: custom is SSPL-1.0",
        "VIOLATION no-new-licences: default is GPL-3.0-only",
    ]
    assert main([str(before), str(after), "--no-default-policy", "--forbid-licence", "SSPL-1.0"]) == 1
    assert capsys.readouterr().err.splitlines() == ["VIOLATION no-new-licences: custom is SSPL-1.0"]


def test_default_policy_checks_every_individually_declared_licence():
    package = {
        "name": "multiple",
        "version": "1.0.0",
        "purl": "pkg:pypi/multiple@1.0.0",
        "licenses": [
            {"license": {"id": "MIT"}},
            {"license": {"id": "GPL-3.0-only"}},
            {"license": {"id": "GPL-3.0-only"}},
        ],
    }
    diff = _diff([], [package])
    assert [violation.detail for violation in default_policy().evaluate(diff)] == ["multiple is GPL-3.0-only"]


def test_repeated_component_rows_do_not_hide_a_licence():
    package = {"name": "a", "version": "1.0.0", "purl": "pkg:pypi/a@1.0.0"}
    rows = [
        dict(package, licenses=[{"license": {"id": "MIT"}}]),
        dict(package, licenses=[{"license": {"id": "AGPL-3.0-only"}}]),
    ]
    for ordered in (rows, rows[::-1]):
        diff = _diff([], ordered)
        assert len(diff.added) == 1
        assert [violation.detail for violation in default_policy().evaluate(diff)] == ["a is AGPL-3.0-only"]


def test_an_spdx_expression_is_read_rather_than_compared_as_one_string():
    package = {
        "name": "compound",
        "version": "1.0.0",
        "purl": "pkg:pypi/compound@1.0.0",
        "licenses": [{"expression": "MIT AND GPL-3.0-only"}],
    }
    diff = _diff([], [package])
    assert [violation.detail for violation in default_policy().evaluate(diff)] == [
        "compound is GPL-3.0-only (declared MIT AND GPL-3.0-only)"
    ]


def test_a_choice_of_licences_is_not_a_copyleft_obligation():
    package = {
        "name": "dual",
        "version": "1.0.0",
        "purl": "pkg:pypi/dual@1.0.0",
        "licenses": [{"expression": "MIT OR GPL-3.0-only"}],
    }
    assert default_policy().evaluate(_diff([], [package])) == []


def test_every_option_being_forbidden_is_still_a_violation():
    package = {
        "name": "all-copyleft",
        "version": "1.0.0",
        "purl": "pkg:pypi/all-copyleft@1.0.0",
        "licenses": [{"expression": "GPL-3.0-only OR AGPL-3.0-only"}],
    }
    assert [violation.detail for violation in default_policy().evaluate(_diff([], [package]))] == [
        "all-copyleft is GPL-3.0-only (declared GPL-3.0-only OR AGPL-3.0-only)"
    ]


def test_an_expression_and_a_plain_id_on_one_component_are_both_checked():
    package = {
        "name": "mixed",
        "version": "1.0.0",
        "purl": "pkg:pypi/mixed@1.0.0",
        "licenses": [{"license": {"id": "MIT"}}, {"expression": "Apache-2.0 AND GPL-3.0-only"}],
    }
    assert [violation.detail for violation in default_policy().evaluate(_diff([], [package]))] == [
        "mixed is GPL-3.0-only (declared Apache-2.0 AND GPL-3.0-only)"
    ]


def test_a_licence_change_is_not_a_violation_unless_the_rule_is_asked_for():
    before = {"name": "a", "version": "1.0.0", "purl": "pkg:pypi/a@1.0.0", "licenses": [{"license": {"id": "MIT"}}]}
    after = {
        "name": "a",
        "version": "1.0.0",
        "purl": "pkg:pypi/a@1.0.0",
        "licenses": [{"license": {"id": "GPL-3.0-only"}}],
    }
    diff = _diff([before], [after])
    assert default_policy().evaluate(diff) == []
    assert [violation.detail for violation in LicenceChanges().check(diff)] == ["a 1.0.0: MIT -> GPL-3.0-only"]


def test_the_cli_fails_on_a_licence_change_only_with_the_flag(tmp_path, capsys):
    import json

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(
        json.dumps(
            _document(
                {"name": "a", "version": "1.0.0", "purl": "pkg:pypi/a@1.0.0", "licenses": [{"license": {"id": "MIT"}}]}
            )
        ),
        encoding="utf-8",
    )
    after.write_text(
        json.dumps(
            _document(
                {
                    "name": "a",
                    "version": "1.0.0",
                    "purl": "pkg:pypi/a@1.0.0",
                    "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                }
            )
        ),
        encoding="utf-8",
    )
    assert main([str(before), str(after)]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "0 added, 0 removed, 0 changed (0 downgraded), 1 licence changed",
        "licence   a 1.0.0 MIT -> GPL-3.0-only",
    ]
    assert main([str(before), str(after), "--fail-on-licence-change"]) == 1
    assert capsys.readouterr().err.splitlines() == ["VIOLATION licence-changed: a 1.0.0: MIT -> GPL-3.0-only"]


def test_a_republished_artifact_is_not_a_violation_unless_the_rule_is_asked_for():
    before = {
        "name": "a",
        "version": "1.0.0",
        "purl": "pkg:pypi/a@1.0.0",
        "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
    }
    after = {
        "name": "a",
        "version": "1.0.0",
        "purl": "pkg:pypi/a@1.0.0",
        "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
    }
    diff = _diff([before], [after])
    assert default_policy().evaluate(diff) == []
    assert [violation.detail for violation in Republished().check(diff)] == [
        "a 1.0.0 keeps its version but its digests changed"
    ]


def test_the_cli_fails_on_a_republished_artifact_only_with_the_flag(tmp_path, capsys):
    import json

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    for path, digest in ((before, "a"), (after, "b")):
        path.write_text(
            json.dumps(
                _document(
                    {
                        "name": "a",
                        "version": "1.0.0",
                        "purl": "pkg:pypi/a@1.0.0",
                        "hashes": [{"alg": "SHA-256", "content": digest * 64}],
                    }
                )
            ),
            encoding="utf-8",
        )
    assert main([str(before), str(after)]) == 0
    capsys.readouterr()
    assert main([str(before), str(after), "--fail-on-republished"]) == 1
    complaints = capsys.readouterr().err.splitlines()
    assert "VIOLATION republished: a 1.0.0 keeps its version but its digests changed" in complaints
    assert any("the artifact was republished" in line for line in complaints)


def test_a_dependency_edge_change_is_a_violation_only_when_the_rule_is_asked_for():
    from sbomdiff.policy import DependencyChanges

    components = [
        {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0", "bom-ref": "requests"},
        {"name": "urllib3", "version": "2.0.7", "purl": "pkg:pypi/urllib3@2.0.7", "bom-ref": "urllib3"},
    ]
    before = parse_sbom({"specVersion": "1.5", "components": components})
    after = parse_sbom(
        {
            "specVersion": "1.5",
            "components": components,
            "dependencies": [{"ref": "requests", "dependsOn": ["urllib3"]}],
        }
    )
    diff = diff_sboms(before, after)

    assert default_policy().evaluate(diff) == []
    violations = DependencyChanges().check(diff)
    assert [violation.rule for violation in violations] == ["dependency-changed"]
    assert violations[0].detail == "requests now depends on urllib3 2.0.7"
