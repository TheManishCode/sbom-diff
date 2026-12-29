"""Reading a CycloneDX bill of materials without trusting it.

A supply-chain review asks one question: what changed between the build we shipped and the build we are about to ship?
An SBOM answers it only if the answer can be trusted, so this module refuses the inputs that would make a diff quietly
wrong: a document with no spec version, a component with no name, a duplicate purl with two versions.

Refusing is the point. A diff that silently drops a component reports "no change" for a package that was added, which is
the one outcome a supply-chain review exists to prevent.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

__all__ = ["Component", "Sbom", "Subject", "load_sbom", "parse_sbom"]


@dataclass(frozen=True)
class Component:
    """One package in a bill of materials."""

    purl: str
    name: str
    version: str
    licence: str | None = None
    other_licences: tuple[str, ...] = ()
    digests: tuple[str, ...] = ()
    ref: str | None = None

    @property
    def licences(self) -> tuple[str, ...]:
        """Every individually declared licence or SPDX expression, with the first also available as ``licence``."""
        return ((self.licence,) if self.licence is not None else ()) + self.other_licences

    @property
    def identity(self) -> str:
        """The purl without its version: what stays the same when the package is upgraded.

        A purl carries the version, so indexing a bill of materials by purl turns every upgrade into one package removed
        and another added. The identity is what a diff has to key on.
        """
        path_and_query, fragment_marker, subpath = self.purl.partition("#")
        path, query_marker, qualifiers = path_and_query.partition("?")
        marker = path.rfind("@")
        if marker > path.rfind("/"):
            path = path[:marker]
        return path + query_marker + qualifiers + fragment_marker + subpath

    @property
    def ecosystem(self) -> str:
        """The package type from the purl, which is what decides how versions compare."""
        if not self.purl.startswith("pkg:"):
            return ""
        return self.purl[4:].split("/", 1)[0]


@dataclass(frozen=True)
class Subject:
    """The component the document is about: the application these components were built into."""

    name: str
    version: str | None = None

    def __str__(self) -> str:
        return self.name if self.version is None else f"{self.name} {self.version}"


@dataclass(frozen=True)
class Sbom:
    """A parsed document: its spec version, what it describes, the components it declares, and how they depend."""

    spec_version: str
    components: dict[str, Component]
    subject: Subject | None = None
    edges: dict[str, frozenset[str]] = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.components)


def load_sbom(path: Path) -> Sbom:
    """Read one SBOM from disk."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"{path} is not valid JSON: {error.msg} at line {error.lineno}") from error
    if not isinstance(document, dict):
        raise ValueError(f"{path}: JSON root must be an object")
    return parse_sbom(document, source=str(path))


def parse_sbom(document: dict[str, Any], *, source: str = "document") -> Sbom:
    """Validate and index the components of a CycloneDX JSON document."""
    spec_version = document.get("specVersion")
    if not isinstance(spec_version, str) or not spec_version:
        raise ValueError(f"{source}: no specVersion, so this is not a CycloneDX document this tool understands")
    components = document.get("components")
    if not isinstance(components, list):
        raise ValueError(f"{source}: no components array")
    indexed: dict[str, Component] = {}
    refs: dict[str, str] = {}
    for position, raw in _walk_components(components, source=source):
        purl = raw.get("purl")
        name = raw.get("name")
        version = raw.get("version")
        if not isinstance(name, str) or not name:
            raise ValueError(f"{source}: {position} has no name")
        if not isinstance(version, str) or not version:
            raise ValueError(f"{source}: component {name} has no version, so a change to it could not be detected")
        if not isinstance(purl, str) or not purl.startswith("pkg:"):
            raise ValueError(f"{source}: component {name} has no usable purl (got {purl!r})")
        licences = _licences(raw)
        ref = raw.get("bom-ref")
        component = Component(
            purl=purl,
            name=name,
            version=version,
            licence=licences[0] if licences else None,
            other_licences=licences[1:],
            digests=_digests(raw),
            ref=ref if isinstance(ref, str) and ref else None,
        )
        if component.ref is not None:
            claimed = refs.setdefault(component.ref, component.identity)
            if claimed != component.identity:
                raise ValueError(
                    f"{source}: bom-ref {component.ref!r} names two different components, so the dependency "
                    "graph cannot be read from this document"
                )
        if component.identity in indexed:
            previous = indexed[component.identity]
            if previous.version != version:
                raise ValueError(
                    f"{source}: {name} appears twice with different versions ({previous.version} and {version}); "
                    "a bill of materials with two versions of one package cannot be diffed honestly"
                )
            merged = tuple(dict.fromkeys(previous.licences + component.licences))
            digests = tuple(dict.fromkeys(previous.digests + component.digests))
            component = replace(
                previous,
                licence=merged[0] if merged else None,
                other_licences=merged[1:],
                digests=digests,
            )
        indexed[component.identity] = component
    return Sbom(
        spec_version=spec_version,
        components=indexed,
        subject=_subject(document.get("metadata")),
        edges=_edges(document.get("dependencies"), refs, source=source),
    )


def _walk_components(rows: list[object], *, source: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Walk the explicit component inventory in document order, keeping paths for errors."""
    pending = [(f"components[{index}]", rows[index]) for index in reversed(range(len(rows)))]
    while pending:
        position, raw = pending.pop()
        if not isinstance(raw, dict):
            raise ValueError(f"{source}: {position} is not an object")
        yield position, raw
        if "components" not in raw:
            continue
        children = raw["components"]
        path = f"{position}.components"
        if not isinstance(children, list):
            raise ValueError(f"{source}: {path} must be an array")
        pending.extend((f"{path}[{index}]", children[index]) for index in reversed(range(len(children))))


def _edges(dependencies: object, refs: dict[str, str], *, source: str) -> dict[str, frozenset[str]]:
    """Read the dependency graph as identity-to-identity edges, keeping only the parts the inventory can name.

    A document may leave ``dependencies`` out, and a dependency entry may name something the inventory does not list -
    usually the document's own root component, whose list is the inventory itself. Those entries are dropped rather
    than reported, because the diff keys on inventory components and an edge to something unnamed cannot be shown to a
    reviewer. Two entries for the same component are merged, so a document that lists one twice reads as one.
    """
    if dependencies is None:
        return {}
    if not isinstance(dependencies, list):
        raise ValueError(f"{source}: dependencies must be an array")
    edges: dict[str, set[str]] = {}
    for position, entry in enumerate(dependencies):
        if not isinstance(entry, dict):
            raise ValueError(f"{source}: dependencies[{position}] is not an object")
        ref = entry.get("ref")
        if not isinstance(ref, str) or not ref:
            raise ValueError(f"{source}: dependencies[{position}] has no ref")
        depends_on = entry.get("dependsOn", [])
        if not isinstance(depends_on, list):
            raise ValueError(f"{source}: dependencies[{position}].dependsOn must be an array")
        declaring = refs.get(ref)
        if declaring is None:
            continue
        targets = edges.setdefault(declaring, set())
        for target in depends_on:
            if not isinstance(target, str) or not target:
                raise ValueError(f"{source}: dependencies[{position}].dependsOn holds a value that is not a ref")
            if target in refs:
                targets.add(refs[target])
    return {declaring: frozenset(targets) for declaring, targets in edges.items()}


def _licences(raw: dict[str, Any]) -> tuple[str, ...]:
    licences = raw.get("licenses")
    if not isinstance(licences, list):
        return ()
    labels: dict[str, None] = {}
    for entry in licences:
        if not isinstance(entry, dict):
            continue
        expression = entry.get(
            "expression"
        )  # an SPDX expression such as "MIT OR GPL-3.0-only": a declaration in its own right
        if isinstance(expression, str) and expression.strip():
            labels[expression.strip()] = None
            continue
        licence = entry.get("license")
        if not isinstance(licence, dict):
            continue
        identifier = licence.get("id")
        label = identifier if isinstance(identifier, str) and identifier else licence.get("name")
        if isinstance(label, str) and label:
            labels[label] = None
    return tuple(labels)


def _subject(metadata: object) -> Subject | None:
    """The document's own component, when it names one. Absent or nameless metadata is not an error: older documents
    and some generators leave it out, and the component inventory is still worth diffing."""
    if not isinstance(metadata, dict):
        return None
    component = metadata.get("component")
    if not isinstance(component, dict):
        return None
    name = component.get("name")
    if not isinstance(name, str) or not name:
        return None
    version = component.get("version")
    return Subject(name=name, version=version if isinstance(version, str) and version else None)


def _digests(raw: dict[str, Any]) -> tuple[str, ...]:
    """Every declared digest as ``ALGORITHM:hex``, upper-cased by algorithm and sorted so order is not a change."""
    hashes = raw.get("hashes")
    if not isinstance(hashes, list):
        return ()
    found: dict[str, None] = {}
    for entry in hashes:
        if not isinstance(entry, dict):
            continue
        algorithm = entry.get("alg")
        content = entry.get("content")
        if isinstance(algorithm, str) and algorithm and isinstance(content, str) and content:
            found[f"{algorithm.upper()}:{content.lower()}"] = None
    return tuple(sorted(found))
