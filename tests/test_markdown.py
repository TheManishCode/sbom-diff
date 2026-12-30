"""The comment a reviewer reads: the same diff, escaped so a name from the document cannot break the table."""

from sbomdiff.diff import diff_sboms
from sbomdiff.markdown import to_markdown
from sbomdiff.model import parse_sbom
from sbomdiff.policy import NoRemovals, Policy


def _document(*components: dict) -> dict:
    return {"specVersion": "1.5", "components": list(components)}


def test_a_clean_diff_says_so_instead_of_printing_an_empty_table():
    document = _document({"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"})
    text = to_markdown(diff_sboms(parse_sbom(document), parse_sbom(document)), [])
    assert "No component, licence, digest or dependency change." in text
    assert "| direction |" not in text


def test_each_change_is_one_row_with_its_direction():
    before = parse_sbom(_document({"name": "flask", "version": "3.0.0", "purl": "pkg:pypi/flask@3.0.0"}))
    after = parse_sbom(
        _document(
            {"name": "flask", "version": "2.3.3", "purl": "pkg:pypi/flask@2.3.3"},
            {"name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
        )
    )
    text = to_markdown(diff_sboms(before, after), [])
    assert "| direction | component | before | after |" in text
    assert "| downgrade | `flask` | `3.0.0` | `2.3.3` |" in text
    assert "| added | `requests` | - | `2.32.3` |" in text


def test_a_name_holding_a_pipe_or_a_newline_cannot_break_the_table():
    before = parse_sbom(_document())
    after = parse_sbom(_document({"name": "odd | name\nsecond line", "version": "1.0.0", "purl": "pkg:pypi/odd@1.0.0"}))
    text = to_markdown(diff_sboms(before, after), [])
    row = next(line for line in text.splitlines() if "odd" in line)
    # five cell boundaries, and the pipe inside the name is escaped so it is not one of them
    assert row.count("|") - row.count("\\|") == 5
    assert "\\|" in row and "\n" not in row


def test_violations_are_listed_with_their_rule():
    before = parse_sbom(_document({"name": "pyyaml", "version": "6.0.2", "purl": "pkg:pypi/pyyaml@6.0.2"}))
    after = parse_sbom(_document())
    diff = diff_sboms(before, after)
    text = to_markdown(diff, Policy(rules=(NoRemovals(),)).evaluate(diff))
    assert "### Violations" in text
    assert "- `no-removals`: pyyaml" in text


def test_a_change_with_no_ordering_is_called_unordered_as_it_is_in_the_json():
    """The text format prints `??` and the JSON says `unordered`; the comment said `unknown`, which is a third word for
    the same thing and the only one a reader cannot look up."""
    before = parse_sbom(_document({"name": "pkg", "version": "1.0.0+abc", "purl": "pkg:generic/pkg@1.0.0+abc"}))
    after = parse_sbom(_document({"name": "pkg", "version": "1.0.0+def", "purl": "pkg:generic/pkg@1.0.0+def"}))
    text = to_markdown(diff_sboms(before, after), [])
    assert "| unordered | `pkg` |" in text
    assert "unknown" not in text
