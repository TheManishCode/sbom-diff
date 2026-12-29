"""The diff is the product: three lists and the direction of each change."""

from pathlib import Path

import pytest

from sbomdiff.diff import diff_sboms
from sbomdiff.model import load_sbom, parse_sbom

FIXTURES = Path(__file__).parent / "fixtures"


def _document(*components: dict[str, str]) -> dict:
    return {"specVersion": "1.5", "components": list(components)}


def test_a_component_added_is_reported_as_added():
    before = parse_sbom(_document())
    after = parse_sbom(_document({"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}))
    diff = diff_sboms(before, after)
    assert [item.name for item in diff.added] == ["requests"]
    assert not diff.removed and not diff.changed


def test_an_upgrade_and_a_downgrade_are_told_apart():
    before = parse_sbom(
        _document(
            {"name": "urllib3", "version": "2.0.7", "purl": "pkg:pypi/urllib3@2.0.7"},
            {"name": "flask", "version": "3.0.0", "purl": "pkg:pypi/flask@3.0.0"},
        )
    )
    after = parse_sbom(
        _document(
            {"name": "urllib3", "version": "2.2.1", "purl": "pkg:pypi/urllib3@2.2.1"},
            {"name": "flask", "version": "2.3.3", "purl": "pkg:pypi/flask@2.3.3"},
        )
    )
    diff = diff_sboms(before, after)
    orderings = {change.name: change.ordering for change in diff.changed}
    assert orderings == {"urllib3": "upgrade", "flask": "downgrade"}
    assert [change.name for change in diff.downgrades] == ["flask"]
    assert diff.summary() == "0 added, 0 removed, 2 changed (1 downgraded)"


def test_identical_documents_produce_an_empty_diff():
    document = _document({"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"})
    assert diff_sboms(parse_sbom(document), parse_sbom(document)).is_empty


def test_a_component_with_no_version_is_refused_because_its_change_could_not_be_seen():
    with pytest.raises(ValueError, match="no version"):
        parse_sbom(_document({"name": "requests", "purl": "pkg:pypi/requests"}))


def test_the_same_package_at_two_versions_is_refused():
    with pytest.raises(ValueError, match="twice"):
        parse_sbom(
            _document(
                {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
                {"name": "requests", "version": "2.32.0", "purl": "pkg:pypi/requests@2.31.0"},
            )
        )


def test_a_document_that_is_not_cyclonedx_is_refused():
    with pytest.raises(ValueError, match="specVersion"):
        parse_sbom({"components": []})


def test_fixtures_load_and_diff_end_to_end():
    before = load_sbom(FIXTURES / "before.json")
    after = load_sbom(FIXTURES / "after.json")
    diff = diff_sboms(before, after)
    assert len(before) == 3 and len(after) == 3
    assert [item.name for item in diff.added] == ["cryptography"]
    assert [item.name for item in diff.removed] == ["pyyaml"]
    assert diff.summary() == "1 added, 1 removed, 2 changed (0 downgraded)"


def test_distinct_purl_subpaths_do_not_collapse_into_one_component():
    one = {"name": "bundle-one", "version": "1.0.0", "purl": "pkg:generic/bundle@1.0.0#libs/one"}
    two = {"name": "bundle-two", "version": "1.0.0", "purl": "pkg:generic/bundle@1.0.0#libs/two"}
    before = parse_sbom(_document(one, two))
    updated = dict(one, version="1.1.0", purl="pkg:generic/bundle@1.1.0#libs/one")
    diff = diff_sboms(before, parse_sbom(_document(two, updated)))
    assert len(before) == 2
    assert not diff.added and not diff.removed
    assert [(change.name, change.ordering) for change in diff.changed] == [("bundle-one", "upgrade")]


def test_qualifiers_and_subpath_are_kept_when_the_purl_version_is_omitted():
    suffix = "?qualifier=a%40b#libs/one"
    before = parse_sbom(_document({"name": "bundle", "version": "1.0.0", "purl": "pkg:generic/bundle" + suffix}))
    after = parse_sbom(_document({"name": "bundle", "version": "1.1.0", "purl": "pkg:generic/bundle@1.1.0" + suffix}))
    diff = diff_sboms(before, after)
    assert not diff.added and not diff.removed
    assert [change.ordering for change in diff.changed] == ["upgrade"]


def test_nested_inventory_components_are_included_in_the_diff():
    child = {"purl": "pkg:pypi/child@1.0.0", "name": "child", "version": "1.0.0"}
    parent = {"purl": "pkg:generic/parent@1.0.0", "name": "parent", "version": "1.0.0", "components": [child]}
    sibling = {"purl": "pkg:pypi/sibling@1.0.0", "name": "sibling", "version": "1.0.0"}
    after = dict(parent, components=[dict(child, purl="pkg:pypi/child@2.0.0", version="2.0.0"), sibling])
    diff = diff_sboms(parse_sbom(_document(parent)), parse_sbom(_document(after)))
    assert [component.name for component in diff.added] == ["sibling"]
    assert [(change.name, change.ordering) for change in diff.changed] == [("child", "upgrade")]
    assert not diff.removed


def test_a_malformed_nested_components_field_reports_its_location():
    bad = {"purl": "pkg:generic/parent@1.0.0", "name": "parent", "version": "1.0.0", "components": {}}
    with pytest.raises(ValueError, match=r"components\[0\]\.components must be an array"):
        parse_sbom(_document(bad))


@pytest.mark.parametrize(
    ("old", "new", "ordering"),
    [
        ("1.0rc2", "1.0rc10", "upgrade"),
        ("1.0", "1.0.post1", "upgrade"),
        ("2!1.0", "1!99.0", "downgrade"),
        ("1.0+build.9", "1.0+build.10", "upgrade"),
        ("1.0.0", "1.0", "unknown"),
        ("1.0", "git-abc", "unknown"),
    ],
)
def test_pypi_components_use_pep440_precedence(old, new, ordering):
    def sbom(version):
        return parse_sbom(_document({"name": "package", "version": version, "purl": f"pkg:pypi/package@{version}"}))

    diff = diff_sboms(sbom(old), sbom(new))
    assert [row.ordering for row in diff.changed] == [ordering]


def _document(*components):
    return {"specVersion": "1.5", "components": list(components)}


def _package(name, version, *licences):
    row = {"name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}"}
    if licences:
        row["licenses"] = [{"license": {"id": licence}} for licence in licences]
    return row


def test_a_licence_change_at_the_same_version_is_reported():
    diff = diff_sboms(
        parse_sbom(_document(_package("requests", "2.32.3", "Apache-2.0"))),
        parse_sbom(_document(_package("requests", "2.32.3", "Apache-2.0", "GPL-3.0-only"))),
    )
    assert diff.changed == []
    assert [change.name for change in diff.licence_changed] == ["requests"]
    change = diff.licence_changed[0]
    assert (change.added, change.removed) == (("GPL-3.0-only",), ())
    assert "1 licence changed" in diff.summary()


def test_the_same_licences_in_another_order_are_not_a_change():
    diff = diff_sboms(
        parse_sbom(_document(_package("requests", "2.32.3", "Apache-2.0", "MIT"))),
        parse_sbom(_document(_package("requests", "2.32.3", "MIT", "Apache-2.0"))),
    )
    assert diff.licence_changed == []
    assert diff.is_empty


def test_an_upgrade_that_also_relicenses_reports_both():
    diff = diff_sboms(
        parse_sbom(_document(_package("urllib3", "2.0.7", "MIT"))),
        parse_sbom(_document(_package("urllib3", "2.2.1", "Apache-2.0"))),
    )
    assert [change.ordering for change in diff.changed] == ["upgrade"]
    change = diff.licence_changed[0]
    assert (change.added, change.removed, change.version) == (("Apache-2.0",), ("MIT",), "2.2.1")


def test_a_licence_appearing_on_a_new_component_is_an_addition_not_a_licence_change():
    diff = diff_sboms(parse_sbom(_document()), parse_sbom(_document(_package("new", "1.0.0", "MIT"))))
    assert [component.name for component in diff.added] == ["new"]
    assert diff.licence_changed == []


def _with_subject(name, version, *components):
    document = _document(*components)
    document["metadata"] = {"component": {"name": name, "version": version, "type": "application"}}
    return document


def test_the_document_s_own_component_is_read_when_it_is_named():
    sbom = parse_sbom(_with_subject("shop", "1.4.0", _package("requests", "2.32.3", "MIT")))
    assert sbom.subject is not None
    assert (sbom.subject.name, sbom.subject.version) == ("shop", "1.4.0")
    assert str(sbom.subject) == "shop 1.4.0"


def test_absent_or_nameless_metadata_is_not_an_error():
    assert parse_sbom(_document()).subject is None
    assert parse_sbom({"specVersion": "1.5", "components": [], "metadata": {}}).subject is None
    assert (
        parse_sbom({"specVersion": "1.5", "components": [], "metadata": {"component": {"version": "1"}}}).subject
        is None
    )
    assert (
        parse_sbom(
            {"specVersion": "1.5", "components": [], "metadata": {"component": {"name": "shop"}}}
        ).subject.version
        is None
    )


def _hashed(name, version, digest, licence="MIT"):
    row = _package(name, version, licence)
    row["hashes"] = [{"alg": "SHA-256", "content": digest}]
    return row


def test_a_republished_artifact_is_reported_at_the_same_version():
    diff = diff_sboms(
        parse_sbom(_document(_hashed("requests", "2.32.3", "a" * 64))),
        parse_sbom(_document(_hashed("requests", "2.32.3", "b" * 64))),
    )
    assert diff.changed == []
    assert [change.name for change in diff.digest_changed] == ["requests"]
    assert diff.digest_changed[0].before == (f"SHA-256:{'a' * 64}",)
    assert "1 digest changed" in diff.summary()


def test_the_same_digests_in_another_order_or_case_are_not_a_change():
    first = _hashed("requests", "2.32.3", "A" * 64)
    first["hashes"].append({"alg": "SHA-1", "content": "c" * 40})
    second = _hashed("requests", "2.32.3", "a" * 64)
    second["hashes"] = [{"alg": "SHA-1", "content": "C" * 40}, {"alg": "SHA-256", "content": "a" * 64}]
    assert diff_sboms(parse_sbom(_document(first)), parse_sbom(_document(second))).digest_changed == []


def test_a_document_without_hashes_is_not_reported_as_changed():
    diff = diff_sboms(
        parse_sbom(_document(_package("requests", "2.32.3", "MIT"))),
        parse_sbom(_document(_hashed("requests", "2.32.3", "a" * 64))),
    )
    assert diff.digest_changed == []


def _graph(components: list[dict], dependencies: list[dict]) -> dict:
    return {"specVersion": "1.5", "components": components, "dependencies": dependencies}


_REQUESTS = {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0", "bom-ref": "requests"}
_URLLIB3 = {"name": "urllib3", "version": "2.0.7", "purl": "pkg:pypi/urllib3@2.0.7", "bom-ref": "urllib3"}


def test_an_edge_that_appears_is_reported_with_both_names():
    before = parse_sbom(_graph([_REQUESTS, _URLLIB3], []))
    after = parse_sbom(_graph([_REQUESTS, _URLLIB3], [{"ref": "requests", "dependsOn": ["urllib3"]}]))

    diff = diff_sboms(before, after)

    assert [str(change) for change in diff.dependency_added] == ["depends   requests -> urllib3 2.0.7"]
    assert diff.dependency_removed == []
    assert not diff.added and not diff.removed and not diff.changed
    assert diff.summary() == "0 added, 0 removed, 0 changed (0 downgraded), 1 dependency added, 0 removed"


def test_an_edge_that_disappears_is_reported_against_the_document_that_declared_it():
    before = parse_sbom(_graph([_REQUESTS, _URLLIB3], [{"ref": "requests", "dependsOn": ["urllib3"]}]))
    after = parse_sbom(_graph([_REQUESTS, _URLLIB3], []))

    diff = diff_sboms(before, after)

    assert [str(change) for change in diff.dependency_removed] == ["no longer requests -> urllib3 2.0.7"]
    assert diff.dependency_added == []


def test_an_edge_naming_something_the_inventory_does_not_list_is_dropped():
    document = _graph([_REQUESTS, _URLLIB3], [{"ref": "the-application", "dependsOn": ["requests", "urllib3"]}])
    assert diff_sboms(parse_sbom(document), parse_sbom(document)).is_empty
    assert parse_sbom(document).edges == {}


def test_edges_of_a_component_that_arrived_are_not_reported_again():
    before = parse_sbom(_graph([_URLLIB3], []))
    after = parse_sbom(_graph([_REQUESTS, _URLLIB3], [{"ref": "requests", "dependsOn": ["urllib3"]}]))

    diff = diff_sboms(before, after)

    assert [component.name for component in diff.added] == ["requests"]
    assert diff.dependency_added == []


def test_an_upgrade_that_keeps_its_edges_reports_no_edge_change():
    before = parse_sbom(_graph([_REQUESTS, _URLLIB3], [{"ref": "requests", "dependsOn": ["urllib3"]}]))
    upgraded = dict(_REQUESTS, version="2.32.3", purl="pkg:pypi/requests@2.32.3")
    after = parse_sbom(_graph([upgraded, _URLLIB3], [{"ref": "requests", "dependsOn": ["urllib3"]}]))

    diff = diff_sboms(before, after)

    assert [change.ordering for change in diff.changed] == ["upgrade"]
    assert diff.dependency_added == [] and diff.dependency_removed == []


def test_one_bom_ref_on_two_components_is_refused():
    clash = {"name": "urllib3", "version": "2.2.1", "purl": "pkg:pypi/urllib3@2.2.1", "bom-ref": "requests"}
    with pytest.raises(ValueError, match="names two different components"):
        parse_sbom(_graph([_REQUESTS, clash], []))
