"""Turning a diff into a decision a build can act on.

A report is read by a person who may not be there. A policy is read by a pipeline that is always there, so the same
comparison can fail a build the moment a dependency goes backwards or a copyleft package arrives.

The rules are small and composable rather than one configurable monolith, because the useful policies are one sentence
each and the sentence is easier to review than the schema: no downgrades, nothing removed, at most N additions, no new
licence from this list.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from sbomdiff.diff import Change, Diff
from sbomdiff.licences import forbidden_in

__all__ = [
    "MAX_ADDED_DEFAULT",
    "DependencyChanges",
    "LicenceChanges",
    "Policy",
    "Republished",
    "Violation",
    "default_policy",
]

MAX_ADDED_DEFAULT = 50


@dataclass(frozen=True)
class Violation:
    """One reason the diff should stop a build."""

    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.rule}: {self.detail}"


class Rule(Protocol):
    """A rule is a name and a way to say what it does not accept."""

    @property
    def name(self) -> str: ...

    def check(self, diff: Diff) -> list[Violation]: ...


@dataclass(frozen=True)
class NoDowngrades:
    """A version that moved backwards is almost never intended, and is worth stopping for."""

    name: str = "no-downgrades"

    def check(self, diff: Diff) -> list[Violation]:
        return [Violation(self.name, f"{change.name} {change.before} -> {change.after}") for change in diff.downgrades]


@dataclass(frozen=True)
class NoRemovals:
    """A dependency that disappeared may have been replaced, or may have been dropped by accident."""

    name: str = "no-removals"

    def check(self, diff: Diff) -> list[Violation]:
        return [Violation(self.name, component.name) for component in diff.removed]


@dataclass(frozen=True)
class MaxAdded:
    """A sudden jump in the dependency count is worth a human look before it ships."""

    limit: int = MAX_ADDED_DEFAULT
    name: str = "max-added"

    def check(self, diff: Diff) -> list[Violation]:
        if len(diff.added) <= self.limit:
            return []
        return [Violation(self.name, f"{len(diff.added)} added, limit is {self.limit}")]


@dataclass(frozen=True)
class NoNewLicences:
    """A new licence arriving in the tree is a legal question, and the build is the right place to raise it."""

    forbidden: tuple[str, ...]
    name: str = "no-new-licences"

    def check(self, diff: Diff) -> list[Violation]:
        violations: list[Violation] = []
        for component in diff.added:
            for declared in component.licences:
                matched = forbidden_in(declared, self.forbidden)
                if matched is None:
                    continue
                detail = f"{component.name} is {matched}"
                if matched != declared:
                    detail += f" (declared {declared})"
                violations.append(Violation(self.name, detail))
        return violations


@dataclass(frozen=True)
class LicenceChanges:
    """A build that already shipped can change its terms without moving a version, and that is a decision to review.

    Opt-in, because a project that relabels a licence on purpose would otherwise fail every build until it edits the
    policy; a reviewer who wants the gate asks for it.
    """

    name: str = "licence-changed"

    def check(self, diff: Diff) -> list[Violation]:
        violations: list[Violation] = []
        for change in diff.licence_changed:
            before = ", ".join(change.before) or "none"
            after = ", ".join(change.after) or "none"
            violations.append(Violation(self.name, f"{change.name} {change.version}: {before} -> {after}"))
        return violations


@dataclass(frozen=True)
class Republished:
    """A build can insist that a dependency's bytes match its version, which is what a hash pin is for.

    Opt-in, because a great many generators omit hashes or rebuild them per platform; a gate that fails on that would
    be turned off rather than fixed.
    """

    name: str = "republished"

    def check(self, diff: Diff) -> list[Violation]:
        return [
            Violation(self.name, f"{change.name} {change.version} keeps its version but its digests changed")
            for change in diff.digest_changed
        ]


@dataclass(frozen=True)
class DependencyChanges:
    """A component that keeps its version while its dependency edges move is not the component that shipped.

    Opt-in, like the other change-without-a-version rule: a generator that resolves a different but equivalent graph
    between two builds would otherwise fail every build until someone turned the gate off.
    """

    name: str = "dependency-changed"

    def check(self, diff: Diff) -> list[Violation]:
        violations = [
            Violation(self.name, f"{change.source_name} now depends on {change.target_name} {change.target_version}")
            for change in diff.dependency_added
        ]
        violations.extend(
            Violation(
                self.name,
                f"{change.source_name} no longer depends on {change.target_name} {change.target_version}",
            )
            for change in diff.dependency_removed
        )
        return violations


@dataclass(frozen=True)
class Policy:
    """A set of rules, and the answer a build needs: the violations, if any."""

    rules: tuple[Rule, ...]

    def evaluate(self, diff: Diff) -> list[Violation]:
        violations: list[Violation] = []
        for rule in self.rules:
            violations.extend(rule.check(diff))
        return violations


def default_policy(*, extra_forbidden: tuple[str, ...] = ()) -> Policy:
    """The rules that are almost always right: nothing backwards, nothing removed, no surprise licence."""
    forbidden = tuple(dict.fromkeys(("GPL-3.0-only", "AGPL-3.0-only", *extra_forbidden)))
    return Policy(rules=(NoDowngrades(), NoRemovals(), NoNewLicences(forbidden=forbidden)))


def describe(change: Change) -> str:
    """A one-line rendering used by the CLI."""
    return str(change)
