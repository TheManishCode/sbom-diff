"""Reviewing by exception, without losing the exceptions.

A policy that fails on every removal is right most of the time and wrong the one time a removal is the point. The usual
answer is to widen the rule until it stops complaining, which also stops it noticing the next removal. An allowance is
narrower: one named change, written down in a file that is reviewed like any other, suppressed from the verdict and
still printed, so the exception is visible in the report rather than absent from it.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from sbomdiff.diff import Diff

__all__ = ["Allowance", "Allowances", "apply_allowances", "load_allowances"]

# What an allowance can name, and the part of the diff it removes.
KINDS = ("add", "remove", "downgrade", "change", "licence", "digest", "dependency")


@dataclass(frozen=True)
class Allowance:
    """One named change that a reviewer has already decided about."""

    kind: str
    identity: str
    reason: str = ""

    def __str__(self) -> str:
        return f"{self.kind} {self.identity}" + (f" ({self.reason})" if self.reason else "")


@dataclass(frozen=True)
class Allowances:
    """Every allowance read from one file, and the line each came from."""

    entries: tuple[Allowance, ...]

    def covers(self, kind: str, identity: str) -> bool:
        return any(entry.kind == kind and entry.identity == identity for entry in self.entries)

    def __len__(self) -> int:
        return len(self.entries)


def load_allowances(path: Path) -> Allowances:
    """Read an allowance file: one ``kind identity [reason]`` per line.

    A line that starts with ``#`` is a comment and blank lines are ignored. The reason is free text to the end of the
    line, and a leading ``#`` before it is decoration rather than a comment, so the reason a reviewer writes next to the
    change is the reason the report prints.
    """
    try:
        # utf-8-sig reads a file without a mark exactly as utf-8 does, and drops the mark an editor leaves in front of
        # the first line - which is usually the comment saying who approved the exception.
        text = path.read_text(encoding="utf-8-sig")
    except OSError as error:
        # The command prefixes this message, so naming the file here once is all the line needs.
        raise ValueError(str(error)) from error
    entries: list[Allowance] = []
    first_line: dict[tuple[str, str], int] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(maxsplit=2)
        if len(parts) < 2:
            raise ValueError(f"{path}: line {number}: expected 'kind identity' and an optional reason")
        kind, identity = parts[0], parts[1]
        if kind not in KINDS:
            raise ValueError(f"{path}: line {number}: {kind!r} is not one of {', '.join(KINDS)}")
        if not identity.startswith("pkg:"):
            raise ValueError(
                f"{path}: line {number}: {identity!r} is not a package identity (a purl without a version)"
            )
        reason = parts[2].strip().lstrip("#").strip() if len(parts) > 2 else ""
        if (kind, identity) in first_line:
            # A copied line suppresses nothing extra and hides which of the two the reviewer meant to keep.
            raise ValueError(
                f"{path}: line {number}: {kind} {identity} is already allowed on line {first_line[(kind, identity)]}"
            )
        first_line[(kind, identity)] = number
        entries.append(Allowance(kind=kind, identity=identity, reason=reason))
    return Allowances(entries=tuple(entries))


def apply_allowances(diff: Diff, allowances: Allowances) -> tuple[Diff, list[Allowance]]:
    """Split the diff into what still counts and what an allowance covers, keeping both in order.

    The returned diff holds the changes that are still the build's business; the list holds the allowances that actually
    covered something, so a stale allowance - one that no longer matches any change - is not reported as if it did.
    """
    used: list[Allowance] = []

    def take(kind: str, identity: str) -> bool:
        if not allowances.covers(kind, identity):
            return False
        used.append(next(entry for entry in allowances.entries if entry.kind == kind and entry.identity == identity))
        return True

    kept = replace(
        diff,
        added=[component for component in diff.added if not take("add", component.identity)],
        removed=[component for component in diff.removed if not take("remove", component.identity)],
        changed=[
            change
            for change in diff.changed
            if not take("downgrade" if change.ordering == "downgrade" else "change", change.purl)
        ],
        licence_changed=[change for change in diff.licence_changed if not take("licence", change.purl)],
        digest_changed=[change for change in diff.digest_changed if not take("digest", change.purl)],
        dependency_added=[change for change in diff.dependency_added if not take("dependency", change.source)],
        dependency_removed=[change for change in diff.dependency_removed if not take("dependency", change.source)],
    )
    return kept, used
