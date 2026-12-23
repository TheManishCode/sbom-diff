"""Reading a CycloneDX bill of materials without trusting it.

A supply-chain review asks one question: what changed between the build we shipped and the build we are about to ship?
An SBOM answers it only if the answer can be trusted, so this module refuses the inputs that would make a diff quietly
wrong: a document with no spec version, a component with no name, a duplicate purl with two versions.

Refusing is the point. A diff that silently drops a component reports "no change" for a package that was added, which is
the one outcome a supply-chain review exists to prevent.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = ["Component", "Sbom", "load_sbom", "parse_sbom"]


@dataclass(frozen=True)
class Component:
    """One package in a bill of materials."""

    purl: str
    name: str
    version: str
    licence: str | None = None

    @property
    def identity(self) -> str:
        """The purl without its version: what stays the same when the package is upgraded.

        A purl carries the version, so indexing a bill of materials by purl turns every upgrade into one package removed
        and another added. The identity is what a diff has to key on.
        """
        head, _, tail = self.purl.partition("@")
        if not tail:
            return self.purl
        # A purl may carry qualifiers after a '?', which belong to the identity rather than the version.
        qualifiers = ""
        if "?" in tail:
            qualifiers = "?" + tail.split("?", 1)[1]
        return head + qualifiers

    @property
    def ecosystem(self) -> str:
        """The package type from the purl, which is what decides how versions compare."""
        if not self.purl.startswith("pkg:"):
            return ""
        return self.purl[4:].split("/", 1)[0]


@dataclass(frozen=True)
class Sbom:
    """A parsed document: its spec version and the components it declares."""

    spec_version: str
    components: dict[str, Component]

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
    for position, raw in enumerate(components):
        if not isinstance(raw, dict):
            raise ValueError(f"{source}: component {position} is not an object")
        purl = raw.get("purl")
        name = raw.get("name")
        version = raw.get("version")
        if not isinstance(name, str) or not name:
            raise ValueError(f"{source}: component {position} has no name")
        if not isinstance(version, str) or not version:
            raise ValueError(f"{source}: component {name} has no version, so a change to it could not be detected")
        if not isinstance(purl, str) or not purl.startswith("pkg:"):
            raise ValueError(f"{source}: component {name} has no usable purl (got {purl!r})")
        component = Component(purl=purl, name=name, version=version, licence=_licence(raw))
        if component.identity in indexed:
            previous = indexed[component.identity]
            if previous.version != version:
                raise ValueError(
                    f"{source}: {name} appears twice with different versions ({previous.version} and {version}); "
                    "a bill of materials with two versions of one package cannot be diffed honestly"
                )
            continue
        indexed[component.identity] = component
    return Sbom(spec_version=spec_version, components=indexed)


def _licence(raw: dict[str, Any]) -> str | None:
    licences = raw.get("licenses")
    if isinstance(licences, list):
        for entry in licences:
            if isinstance(entry, dict):
                licence = entry.get("license")
                if isinstance(licence, dict):
                    identifier = licence.get("id")
                    if isinstance(identifier, str):
                        return identifier
                    label = licence.get("name")
                    if isinstance(label, str):
                        return label
    return None
