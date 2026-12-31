"""The review as a comment a person will actually read.

A pipeline can fail a build, but the change still has to be explained where the change is reviewed. This renders the
same diff the text and JSON formats carry as Markdown: a summary, one table of what moved, and the violations that
failed the build.

Component names come out of the bill of materials, which is not a document this tool wrote, so every value is escaped
before it reaches a table cell: a name holding a pipe or a newline would otherwise break the table it sits in.
"""

from __future__ import annotations

from sbomdiff.allowances import Allowance
from sbomdiff.diff import Diff
from sbomdiff.model import Sbom
from sbomdiff.policy import Violation

__all__ = ["to_markdown"]


def _cell(value: str) -> str:
    """Escape what would end a table cell or the row: pipes, backticks, and any newline."""
    text = " ".join(value.split())
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")


def _code(value: str) -> str:
    """A value inside backticks, with the backticks themselves neutralised."""
    return f"`{_cell(value)}`"


def to_markdown(
    diff: Diff,
    violations: list[Violation],
    before: Sbom | None = None,
    after: Sbom | None = None,
    allowed: list[Allowance] | None = None,
    allowances_file: str | None = None,
    stale_allowances: list[Allowance] | None = None,
) -> str:
    """Render a diff and its violations as Markdown, ending with a newline."""
    lines: list[str] = ["## SBOM diff", ""]
    if before is not None and after is not None and before.subject is not None and after.subject is not None:
        lines.extend([f"Subject: {_code(str(before.subject))} to {_code(str(after.subject))}", ""])
    lines.extend([diff.summary(), ""])
    if allowances_file is not None:
        lines.extend([f"allowances: {_code(str(allowances_file))}", ""])
    if stale_allowances:
        named = ", ".join(_code(str(entry)) for entry in stale_allowances)
        lines.extend([f"stale allowances: {named} matched nothing in this diff and can be deleted", ""])

    if diff.is_empty:
        lines.extend(["No component, licence, digest or dependency change.", ""])
    rows: list[str] = []
    for component in diff.added:
        rows.append(f"| added | {_code(component.name)} | - | {_code(component.version)} |")
    for component in diff.removed:
        rows.append(f"| removed | {_code(component.name)} | {_code(component.version)} | - |")
    for change in diff.changed:
        direction = "unordered" if change.ordering == "unknown" else change.ordering
        rows.append(f"| {direction} | {_code(change.name)} | {_code(change.before)} | {_code(change.after)} |")
    if rows:
        lines.extend(["| direction | component | before | after |", "| --- | --- | --- | --- |", *rows, ""])

    for licence_change in diff.licence_changed:
        before_labels = ", ".join(licence_change.before) or "none"
        after_labels = ", ".join(licence_change.after) or "none"
        lines.append(
            f"- licence changed: {_code(licence_change.name)} {_code(licence_change.version)} "
            f"({_cell(before_labels)} to {_cell(after_labels)})"
        )
    for digest_change in diff.digest_changed:
        lines.append(
            f"- digests changed under an unchanged version: {_code(digest_change.name)} "
            f"{_code(digest_change.version)}, the artifact was republished"
        )
    for dependency in diff.dependency_added:
        lines.append(
            f"- depends: {_code(dependency.source_name)} to {_code(dependency.target_name)} "
            f"{_code(dependency.target_version)}"
        )
    for dropped in diff.dependency_removed:
        lines.append(
            f"- no longer depends: {_code(dropped.source_name)} to {_code(dropped.target_name)} "
            f"{_code(dropped.target_version)}"
        )
    if diff.licence_changed or diff.digest_changed or diff.dependency_added or diff.dependency_removed:
        lines.append("")

    if allowed:
        lines.extend(["### Allowed by the allowance file", ""])
        lines.extend(f"- {_cell(str(allowance))}" for allowance in allowed)
        lines.append("")

    if violations:
        lines.extend(["### Violations", ""])
        lines.extend(f"- {_code(violation.rule)}: {_cell(violation.detail)}" for violation in violations)
        lines.append("")
    return "\n".join(lines)
