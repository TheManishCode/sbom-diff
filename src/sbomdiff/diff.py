"""What changed between two bills of materials, in the terms a reviewer needs.

The output is deliberately three lists and no prose: added, removed, and changed-with-direction. A reviewer reads it to
decide whether a release is safe, and a machine reads it to fail a build.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sbomdiff.model import Component, Sbom
from sbomdiff.versions import compare

__all__ = ["Change", "DependencyChange", "Diff", "DigestChange", "LicenceChange", "diff_sboms"]


@dataclass(frozen=True)
class Change:
    """One component that differs between the two documents."""

    purl: str
    name: str
    before: str
    after: str
    ordering: str

    def __str__(self) -> str:
        arrow = {"upgrade": "->", "downgrade": "->", "unknown": "??"}[self.ordering]
        return f"{self.ordering:9} {self.name} {self.before} {arrow} {self.after}"


@dataclass(frozen=True)
class LicenceChange:
    """One component whose declared licensing differs between the two documents.

    A licence can change without the version moving - a republished artifact, a corrected manifest, or a project that
    relicensed between two builds of the same release. A version-only diff cannot see it, and the answer a reviewer
    needs is not "the versions are equal" but "the terms changed".
    """

    purl: str
    name: str
    version: str
    before: tuple[str, ...]
    after: tuple[str, ...]

    @property
    def added(self) -> tuple[str, ...]:
        return tuple(label for label in self.after if label not in self.before)

    @property
    def removed(self) -> tuple[str, ...]:
        return tuple(label for label in self.before if label not in self.after)

    def __str__(self) -> str:
        before = ", ".join(self.before) or "none"
        after = ", ".join(self.after) or "none"
        return f"licence   {self.name} {self.version} {before} -> {after}"


@dataclass(frozen=True)
class DigestChange:
    """One component whose declared digests differ between the two documents.

    A hash that changes under an unchanged version means the artifact was republished: the same name and version now
    names different bytes. A version diff cannot see that, and it is the one change where "same version" is not
    reassurance.
    """

    purl: str
    name: str
    version: str
    before: tuple[str, ...]
    after: tuple[str, ...]

    def __str__(self) -> str:
        return f"digest    {self.name} {self.version} {_short(self.before)} -> {_short(self.after)}"


def _short(digests: tuple[str, ...]) -> str:
    """Algorithm and the first sixteen hex characters: enough to see the change, not a wall of hex."""
    return (
        ", ".join(
            digest if len(digest) <= 24 else f"{digest.split(':', 1)[0]}:{digest.split(':', 1)[1][:16]}…"
            for digest in digests
        )
        or "none"
    )


@dataclass(frozen=True)
class DependencyChange:
    """One dependency edge that appeared or disappeared between the two documents.

    The inventory says a package is present; the graph says who brought it in. A package that keeps its version but
    gains or loses a dependency is not the same package, and a review that only counts inventory entries cannot see it.
    """

    source: str
    target: str
    source_name: str
    target_name: str
    target_version: str
    added: bool

    def __str__(self) -> str:
        label = "depends" if self.added else "no longer"
        return f"{label:9} {self.source_name} -> {self.target_name} {self.target_version}"


@dataclass
class Diff:
    """The whole comparison."""

    added: list[Component] = field(default_factory=list)
    removed: list[Component] = field(default_factory=list)
    changed: list[Change] = field(default_factory=list)
    licence_changed: list[LicenceChange] = field(default_factory=list)
    digest_changed: list[DigestChange] = field(default_factory=list)
    dependency_added: list[DependencyChange] = field(default_factory=list)
    dependency_removed: list[DependencyChange] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (
            self.added
            or self.removed
            or self.changed
            or self.licence_changed
            or self.digest_changed
            or self.dependency_added
            or self.dependency_removed
        )

    @property
    def downgrades(self) -> list[Change]:
        return [change for change in self.changed if change.ordering == "downgrade"]

    @property
    def unorderable(self) -> list[Change]:
        return [change for change in self.changed if change.ordering == "unknown"]

    def summary(self) -> str:
        text = (
            f"{len(self.added)} added, {len(self.removed)} removed, "
            f"{len(self.changed)} changed ({len(self.downgrades)} downgraded)"
        )
        if self.licence_changed:
            text += f", {len(self.licence_changed)} licence changed"
        if self.digest_changed:
            text += f", {len(self.digest_changed)} digest changed"
        if self.dependency_added or self.dependency_removed:
            text += f", {len(self.dependency_added)} dependency added, {len(self.dependency_removed)} removed"
        return text


def diff_sboms(before: Sbom, after: Sbom) -> Diff:
    """Compare two documents by purl, and say which way each changed version moved."""
    diff = Diff()
    for purl, component in after.components.items():
        previous = before.components.get(purl)
        if previous is None:
            diff.added.append(component)
            continue
        if set(previous.licences) != set(component.licences):
            diff.licence_changed.append(
                LicenceChange(
                    purl=purl,
                    name=component.name,
                    version=component.version,
                    before=previous.licences,
                    after=component.licences,
                )
            )
        if previous.digests and component.digests and previous.digests != component.digests:
            diff.digest_changed.append(
                DigestChange(
                    purl=purl,
                    name=component.name,
                    version=component.version,
                    before=previous.digests,
                    after=component.digests,
                )
            )
        if previous.version != component.version:
            diff.changed.append(
                Change(
                    purl=purl,
                    name=component.name,
                    before=previous.version,
                    after=component.version,
                    ordering=compare(previous.version, component.version, ecosystem=component.ecosystem),
                )
            )
    for purl, component in before.components.items():
        if purl not in after.components:
            diff.removed.append(component)
    _diff_edges(before, after, diff)
    diff.added.sort(key=lambda item: item.purl)
    diff.removed.sort(key=lambda item: item.purl)
    diff.changed.sort(key=lambda item: item.purl)
    diff.licence_changed.sort(key=lambda item: item.purl)
    diff.digest_changed.sort(key=lambda item: item.purl)
    diff.dependency_added.sort(key=lambda item: (item.source, item.target))
    diff.dependency_removed.sort(key=lambda item: (item.source, item.target))
    return diff


def _edge_change(identity: str, target: str, document: Sbom, *, added: bool) -> DependencyChange:
    """Name both ends of an edge from the document that declares it, so a line reads as a sentence."""
    source = document.components[identity]
    dependency = document.components[target]
    return DependencyChange(
        source=identity,
        target=target,
        source_name=source.name,
        target_name=dependency.name,
        target_version=dependency.version,
        added=added,
    )


def _diff_edges(before: Sbom, after: Sbom, diff: Diff) -> None:
    """Compare the dependency graph for every component the two documents both list.

    A component that arrived or left is already reported once, with its whole subtree, so its edges would be noise.
    """
    for identity in sorted(set(before.components) & set(after.components)):
        previous = before.edges.get(identity, frozenset())
        current = after.edges.get(identity, frozenset())
        for target in sorted(current - previous):
            diff.dependency_added.append(_edge_change(identity, target, after, added=True))
        for target in sorted(previous - current):
            diff.dependency_removed.append(_edge_change(identity, target, before, added=False))
