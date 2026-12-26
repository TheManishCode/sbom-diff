"""Order dotted versions with SemVer-style precedence; unfamiliar formats stay unordered."""

from __future__ import annotations

import re
from typing import Literal

from packaging.version import Version

__all__ = ["Ordering", "compare"]

_IDENTIFIER = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_DOTTED = re.compile(rf"v?([0-9]+(?:\.[0-9]+)+)(?:-({_IDENTIFIER}))?(?:\+{_IDENTIFIER})?")

Ordering = Literal["upgrade", "downgrade", "unknown"]
_Prerelease = tuple[tuple[int, int, str], ...]


def _parts(version: str) -> tuple[list[int], _Prerelease] | None:
    match = _DOTTED.fullmatch(version)
    if match is None:
        return None
    base, prerelease = match.groups()
    try:
        numbers = [int(part) for part in base.split(".")]
        identifiers = (
            tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in prerelease.split("."))
            if prerelease
            else ()
        )
    except ValueError:
        return None  # Oversized numeric inputs are not comparable.
    return numbers, identifiers


def compare(old: str, new: str, *, ecosystem: str = "") -> Ordering:
    """Compare PyPI versions using PEP 440; otherwise compare dotted versions."""
    if old == new:
        return "unknown"
    if ecosystem == "pypi":
        try:
            old_version, new_version = Version(old), Version(new)
        except ValueError:
            return "unknown"
        if new_version == old_version:
            return "unknown"
        return "upgrade" if new_version > old_version else "downgrade"
    left, right = _parts(old), _parts(new)
    if left is None or right is None:
        return "unknown"
    left_numbers, left_pre = left
    right_numbers, right_pre = right
    width = max(len(left_numbers), len(right_numbers))
    left_numbers += [0] * (width - len(left_numbers))
    right_numbers += [0] * (width - len(right_numbers))
    if left_numbers != right_numbers:
        return "upgrade" if right_numbers > left_numbers else "downgrade"
    if left_pre == right_pre:
        return "unknown"
    if not left_pre:
        return "downgrade"
    if not right_pre:
        return "upgrade"
    return "upgrade" if right_pre > left_pre else "downgrade"
