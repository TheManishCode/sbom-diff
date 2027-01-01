"""The command a pipeline runs.

Exit codes are the interface: 0 when the policy passes, 1 when it does not, 2 for input or output errors. A tool
that reports a policy failure with exit 0 is a tool that cannot fail a build.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from sbomdiff.allowances import Allowance, apply_allowances, load_allowances
from sbomdiff.diff import Diff, diff_sboms
from sbomdiff.markdown import to_markdown
from sbomdiff.model import Component, Sbom, load_sbom
from sbomdiff.policy import (
    DependencyChanges,
    LicenceChanges,
    MaxAdded,
    NoDowngrades,
    NoNewLicences,
    NoRemovals,
    Policy,
    Republished,
    Rule,
    Violation,
    default_policy,
)
from sbomdiff.sarif import to_sarif

__all__ = ["main"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sbom-diff", description="Diff two CycloneDX SBOMs and apply a policy.")
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--fail-on-downgrade", action="store_true", help="fail if any version moved backwards")
    parser.add_argument("--fail-on-removal", action="store_true", help="fail if any component disappeared")
    parser.add_argument("--max-added", type=int, default=None, help="fail if more than this many components arrived")
    parser.add_argument(
        "--forbid-licence",
        action="append",
        default=[],
        help="fail if a newly added component carries this licence (repeatable)",
    )
    parser.add_argument(
        "--fail-on-republished",
        action="store_true",
        help="fail if a component keeps its version but its declared digests changed",
    )
    parser.add_argument(
        "--fail-on-licence-change",
        action="store_true",
        help="fail if a component's declared licensing changed, even at the same version",
    )
    parser.add_argument(
        "--fail-on-dependency-change",
        action="store_true",
        help="fail if a dependency edge appeared or disappeared for a component present in both documents",
    )
    parser.add_argument("--no-default-policy", action="store_true", help="use only the flags given")
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="write text, JSON or Markdown (for a review comment) to stdout",
    )
    parser.add_argument("--sarif", type=Path, default=None, help="write the violations as a SARIF document here")
    parser.add_argument(
        "--allowances",
        type=Path,
        default=None,
        help="a file naming changes a reviewer has already decided about, one 'kind identity [reason]' per line",
    )
    parser.add_argument(
        "--fail-on-stale-allowance",
        action="store_true",
        help="fail if an allowance in that file matched nothing, so an exception that outlived its change is noticed",
    )
    args = parser.parse_args(argv)

    if args.max_added is not None and args.max_added < 0:
        print("sbom-diff: --max-added cannot be negative; omit it to leave additions unlimited", file=sys.stderr)
        return 2
    if any(not name.strip() for name in args.forbid_licence):
        print(
            "sbom-diff: --forbid-licence needs a licence name; an empty value would build a policy that bans nothing",
            file=sys.stderr,
        )
        return 2
    forbidden = tuple(args.forbid_licence)
    rules: list[Rule] = []
    if args.no_default_policy:
        if args.fail_on_downgrade:
            rules.append(NoDowngrades())
        if args.fail_on_removal:
            rules.append(NoRemovals())
        if forbidden:
            rules.append(NoNewLicences(forbidden=forbidden))
    else:
        rules.extend(default_policy(extra_forbidden=forbidden).rules)
    if args.max_added is not None:
        rules.append(MaxAdded(limit=args.max_added))
    if args.fail_on_licence_change:
        rules.append(LicenceChanges())
    if args.fail_on_republished:
        rules.append(Republished())
    if args.fail_on_dependency_change:
        rules.append(DependencyChanges())
    policy = Policy(rules=tuple(rules))

    try:
        before = load_sbom(args.before)
        after = load_sbom(args.after)
    except (OSError, ValueError) as error:
        print(f"cannot read the bills of materials: {error}", file=sys.stderr)
        return 2

    diff = diff_sboms(before, after)
    allowed: list[Allowance] = []
    stale: list[Allowance] = []
    if args.allowances is not None:
        try:
            allowances = load_allowances(args.allowances)
        except ValueError as error:
            print(f"cannot read the allowances: {error}", file=sys.stderr)
            return 2
        diff, allowed = apply_allowances(diff, allowances)
        stale = [entry for entry in allowances.entries if entry not in allowed]
        for entry in stale:
            print(
                f"WARNING allowance matched nothing: {entry} - the change it was written for is gone, so the "
                "line can be deleted",
                file=sys.stderr,
            )
    violations = policy.evaluate(diff)
    if args.sarif is not None:
        document = to_sarif(
            diff,
            violations,
            sbom_uri=str(args.after),
            allowances_file=None if args.allowances is None else str(args.allowances),
            stale_allowances=stale,
        )
        try:
            _write_report(args.sarif, json.dumps(document, indent=2) + "\n", (args.before, args.after))
        except OSError as error:
            print(f"cannot write SARIF: {error}", file=sys.stderr)
            return 2

    if args.format == "json":
        report = _json_report(
            diff, violations, before, after, allowed, args.allowances, stale, args.fail_on_stale_allowance
        )
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print(to_markdown(diff, violations, before, after, allowed, args.allowances, stale))
    else:
        print(diff.summary())
        for component in diff.added:
            print(f"added     {component.name} {component.version}")
        for component in diff.removed:
            print(f"removed   {component.name} {component.version}")
        for change in diff.changed:
            print(str(change))
        for licence_change in diff.licence_changed:
            print(str(licence_change))
        for digest_change in diff.digest_changed:
            print(str(digest_change))
        for dependency_change in (*diff.dependency_added, *diff.dependency_removed):
            print(str(dependency_change))
        for allowance in allowed:
            print(f"allowed   {allowance}")
        for entry in stale:
            # The warning for these goes to stderr; the report a person reads should name them too.
            print(f"stale     {entry}")
        if args.sarif is not None:
            print(f"wrote {args.sarif}")
    for republished in diff.digest_changed:
        print(
            f"WARNING {republished.name} {republished.version} keeps its version but its digests changed: "
            "the artifact was republished",
            file=sys.stderr,
        )
    if before.subject is not None and after.subject is not None:
        if before.subject.name != after.subject.name:
            print(
                f"WARNING the documents describe different things: {before.subject} and {after.subject}",
                file=sys.stderr,
            )
        elif args.format != "json":
            print(f"subject   {before.subject} -> {after.subject}")
    elif before.subject is not None or after.subject is not None:
        named = before.subject if before.subject is not None else after.subject
        side = "before" if before.subject is not None else "after"
        print(
            f"WARNING only the {side} document names the component it describes ({named}), so the two may not be the "
            "pair you meant to compare",
            file=sys.stderr,
        )
    for violation in violations:
        print(f"VIOLATION {violation}", file=sys.stderr)
    return 1 if violations or (args.fail_on_stale_allowance and stale) else 0


def _component_json(component: Component) -> dict[str, object]:
    return {
        "purl": component.purl,
        "name": component.name,
        "version": component.version,
        "licences": list(component.licences),
    }


def _json_report(
    diff: Diff,
    violations: list[Violation],
    before: Sbom | None = None,
    after: Sbom | None = None,
    allowed: list[Allowance] | None = None,
    allowances_file: Path | None = None,
    stale_allowances: list[Allowance] | None = None,
    fail_on_stale: bool = False,
) -> dict[str, object]:
    return {
        "schema_version": 4,
        "subject": {
            "before": None if before is None or before.subject is None else str(before.subject),
            "after": None if after is None or after.subject is None else str(after.subject),
        },
        "summary": {
            "added": len(diff.added),
            "removed": len(diff.removed),
            "changed": len(diff.changed),
            "downgraded": len(diff.downgrades),
            "unordered": len(diff.unorderable),
            "licence_changed": len(diff.licence_changed),
            "digest_changed": len(diff.digest_changed),
            "dependency_added": len(diff.dependency_added),
            "dependency_removed": len(diff.dependency_removed),
        },
        "added": [_component_json(component) for component in diff.added],
        "removed": [_component_json(component) for component in diff.removed],
        "changed": [
            {
                "identity": change.purl,
                "name": change.name,
                "before": change.before,
                "after": change.after,
                "ordering": "unordered" if change.ordering == "unknown" else change.ordering,
            }
            for change in diff.changed
        ],
        "licence_changed": [
            {
                "identity": change.purl,
                "name": change.name,
                "version": change.version,
                "added": list(change.added),
                "removed": list(change.removed),
                "before": list(change.before),
                "after": list(change.after),
            }
            for change in diff.licence_changed
        ],
        "digest_changed": [
            {
                "identity": change.purl,
                "name": change.name,
                "version": change.version,
                "before": list(change.before),
                "after": list(change.after),
            }
            for change in diff.digest_changed
        ],
        "dependency_added": [
            {
                "source": change.source,
                "source_name": change.source_name,
                "target": change.target,
                "target_name": change.target_name,
                "target_version": change.target_version,
            }
            for change in diff.dependency_added
        ],
        "dependency_removed": [
            {
                "source": change.source,
                "source_name": change.source_name,
                "target": change.target,
                "target_name": change.target_name,
                "target_version": change.target_version,
            }
            for change in diff.dependency_removed
        ],
        "allowances_file": None if allowances_file is None else str(allowances_file),
        "allowed": [
            {"kind": allowance.kind, "identity": allowance.identity, "reason": allowance.reason}
            for allowance in allowed or []
        ],
        # An allowance that matched nothing suppressed nothing: the artifact records it so a reader of the report, and
        # not only a reader of stderr, can see the line that outlived its change.
        "stale_allowances": [
            {"kind": allowance.kind, "identity": allowance.identity, "reason": allowance.reason}
            for allowance in stale_allowances or []
        ],
        "failed_on_stale_allowance": bool(stale_allowances) and fail_on_stale,
        "violations": [{"rule": violation.rule, "detail": violation.detail} for violation in violations],
    }


def _write_report(destination: Path, text: str, inputs: tuple[Path, Path]) -> None:
    for source in inputs:
        try:
            if destination.samefile(source):
                raise OSError("the report cannot overwrite an input SBOM")
        except FileNotFoundError:
            pass  # The report does not have to exist yet.
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(text)
            handle.close()
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
