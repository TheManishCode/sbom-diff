"""Version ordering is where a diff stops being useful, so the edges are pinned."""

import pytest

from sbomdiff.versions import compare


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("1.2.3", "1.2.4", "upgrade"),
        ("1.2.4", "1.2.3", "downgrade"),
        ("1.9.0", "1.10.0", "upgrade"),
        ("2.0.0", "10.0.0", "upgrade"),
        ("1.0", "1.0.1", "upgrade"),
        ("1.0.0-rc1", "1.0.0", "upgrade"),
        ("1.0.0", "1.0.0-rc1", "downgrade"),
        ("1.0.0-rc1", "1.0.0-rc2", "upgrade"),
        ("1.0.0", "1.0.0", "unknown"),
        ("nightly", "latest", "unknown"),
        ("2024-01-01", "2024-02-01", "unknown"),
    ],
)
def test_versions_compare_in_the_direction_a_reviewer_expects(old: str, new: str, expected: str):
    assert compare(old, new) == expected


def test_a_prerelease_is_older_than_its_release():
    assert compare("3.0.0-beta.2", "3.0.0") == "upgrade"


def test_a_tag_that_is_not_a_version_is_reported_as_unordered_rather_than_guessed():
    assert compare("sha-abc123", "sha-def456") == "unknown"


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("1.2.3", "1.2.3+build.2", "unknown"),
        ("1.2.3+build.2", "1.2.3+build.1", "unknown"),
        ("1.2.3-rc.2", "1.2.3-rc.10", "upgrade"),
        ("1.2.3-rc.10", "1.2.3-rc.2", "downgrade"),
        ("1.2.3-alpha.9", "1.2.3-alpha.beta", "upgrade"),
        ("1.2.3-rc.1+build.7", "1.2.3+build.1", "upgrade"),
        ("1.2.3-rc.1", "1.2.3-rc.1.0", "upgrade"),
    ],
)
def test_build_metadata_and_prerelease_identifiers_are_not_sorted_as_one_string(old, new, expected):
    assert compare(old, new) == expected
