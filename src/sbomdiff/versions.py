"""Comparing versions the way the ecosystem does, and saying so when it cannot.

A supply-chain diff that reports "changed" without saying "upgraded" or "downgraded" leaves the reviewer to do the part
that matters. But versions are not one format: semver has three parts and prereleases, Python has epochs and post
releases, and an image tag is whatever the publisher typed.

So this module compares what it can and returns "unknown ordering" for the rest, which the report prints as exactly that
rather than guessing an arrow in the wrong direction.
"""

from __future__ import annotations

import re

__all__ = ["Ordering", "compare"]

_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+](.*))?$")
_LOOSE = re.compile(r"^v?(\d+(?:\.\d+)+)(?:[-+](.*))?$")

Ordering = str  # one of "upgrade", "downgrade", "unknown"


def _numeric_parts(version: str) -> tuple[list[int], str] | None:
    match = _SEMVER.match(version) or _LOOSE.match(version)
    if match is None:
        return None
    groups = match.groups()
    if len(groups) == 4:
        parts = [groups[0], groups[1], groups[2]]
        suffix = groups[3]
    else:
        parts = groups[0].split(".")
        suffix = groups[1]
    return [int(part) for part in parts], suffix or ""


def compare(old: str, new: str) -> Ordering:
    """Whether ``new`` is an upgrade, a downgrade, or not comparable to ``old``."""
    if old == new:
        return "unknown"
    left, right = _numeric_parts(old), _numeric_parts(new)
    if left is None or right is None:
        return "unknown"
    left_numbers, left_suffix = left
    right_numbers, right_suffix = right
    width = max(len(left_numbers), len(right_numbers))
    left_numbers += [0] * (width - len(left_numbers))
    right_numbers += [0] * (width - len(right_numbers))
    if left_numbers != right_numbers:
        return "upgrade" if right_numbers > left_numbers else "downgrade"
    # Same numbers: a prerelease is older than the release it precedes, so 2.0.0-rc1 -> 2.0.0 is an upgrade.
    if left_suffix == right_suffix:
        return "unknown"
    if not left_suffix:
        return "downgrade"
    if not right_suffix:
        return "upgrade"
    return "upgrade" if right_suffix > left_suffix else "downgrade"
