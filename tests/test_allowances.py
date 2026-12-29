"""An allowance suppresses one named change from the verdict, and the report still shows it."""

import pytest

from sbomdiff.allowances import Allowance, Allowances, apply_allowances, load_allowances
from sbomdiff.diff import diff_sboms
from sbomdiff.model import parse_sbom
from sbomdiff.policy import NoRemovals, Policy


def _document(*components: dict) -> dict:
    return {"specVersion": "1.5", "components": list(components)}


_PYYAML = {"name": "pyyaml", "version": "6.0.1", "purl": "pkg:pypi/pyyaml@6.0.1"}
_FLASK = {"name": "flask", "version": "3.0.0", "purl": "pkg:pypi/flask@3.0.0"}


def test_an_allowance_covers_the_one_change_it_names_and_no_other():
    diff = diff_sboms(parse_sbom(_document(_PYYAML, _FLASK)), parse_sbom(_document(_FLASK)))
    allowances = Allowances(entries=(Allowance(kind="remove", identity="pkg:pypi/pyyaml"),))

    kept, used = apply_allowances(diff, allowances)

    assert [component.name for component in kept.removed] == []
    assert [str(entry) for entry in used] == ["remove pkg:pypi/pyyaml"]
    assert Policy(rules=(NoRemovals(),)).evaluate(kept) == []


def test_a_change_without_an_allowance_still_fails_the_policy():
    diff = diff_sboms(parse_sbom(_document(_PYYAML, _FLASK)), parse_sbom(_document(_FLASK)))
    kept, used = apply_allowances(diff, Allowances(entries=(Allowance(kind="add", identity="pkg:pypi/pyyaml"),)))

    assert [component.name for component in kept.removed] == ["pyyaml"]
    assert used == []
    assert [violation.rule for violation in Policy(rules=(NoRemovals(),)).evaluate(kept)] == ["no-removals"]


def test_a_downgrade_allowance_does_not_also_cover_an_upgrade():
    before = parse_sbom(_document(_FLASK))
    after = parse_sbom(_document({"name": "flask", "version": "2.3.3", "purl": "pkg:pypi/flask@2.3.3"}))
    diff = diff_sboms(before, after)

    kept, used = apply_allowances(diff, Allowances(entries=(Allowance(kind="downgrade", identity="pkg:pypi/flask"),)))
    assert kept.changed == [] and [entry.kind for entry in used] == ["downgrade"]

    upgraded = diff_sboms(after, before)
    kept, used = apply_allowances(
        upgraded, Allowances(entries=(Allowance(kind="downgrade", identity="pkg:pypi/flask"),))
    )
    assert [change.ordering for change in kept.changed] == ["upgrade"] and used == []


def test_the_file_holds_comments_reasons_and_refuses_what_it_cannot_read(tmp_path):
    path = tmp_path / "allowances.txt"
    path.write_text(
        "# approved by the security review on 12 Dec\n"
        "remove pkg:pypi/pyyaml  # the package was replaced by a vendored copy\n"
        "\n"
        "add pkg:pypi/cryptography\n",
        encoding="utf-8",
    )
    allowances = load_allowances(path)
    assert [str(entry) for entry in allowances.entries] == [
        "remove pkg:pypi/pyyaml (the package was replaced by a vendored copy)",
        "add pkg:pypi/cryptography",
    ]

    for bad, message in (
        ("remove\n", "expected 'kind identity'"),
        ("delete pkg:pypi/x\n", "is not one of"),
        ("remove requests\n", "is not a package identity"),
    ):
        path.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError, match=message):
            load_allowances(path)
