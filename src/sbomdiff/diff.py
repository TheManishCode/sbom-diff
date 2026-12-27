"""What changed between two bills of materials, in the terms a reviewer needs.

The output is deliberately three lists and no prose: added, removed, and changed-with-direction. A reviewer reads it to
decide whether a release is safe, and a machine reads it to fail a build.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sbomdiff.model import Component, Sbom
from sbomdiff.versions import compare

__all__ = ["Change", "Diff", "LicenceChange", "diff_sboms"]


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


@dataclass
class Diff:
    """The whole comparison."""

    added: list[Component] = field(default_factory=list)
    removed: list[Component] = field(default_factory=list)
    changed: list[Change] = field(default_factory=list)
    licence_changed: list[LicenceChange] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.changed or self.licence_changed)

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
    diff.added.sort(key=lambda item: item.purl)
    diff.removed.sort(key=lambda item: item.purl)
    diff.changed.sort(key=lambda item: item.purl)
    diff.licence_changed.sort(key=lambda item: item.purl)
    return diff
