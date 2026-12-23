"""The command a pipeline runs.

Exit codes are the interface: 0 when the policy passes, 1 when it does not, 2 for input or output errors. A tool
that reports a policy failure with exit 0 is a tool that cannot fail a build.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sbomdiff.diff import diff_sboms
from sbomdiff.model import load_sbom
from sbomdiff.policy import MaxAdded, NoDowngrades, NoNewLicences, NoRemovals, Policy, Rule, default_policy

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
    parser.add_argument("--no-default-policy", action="store_true", help="use only the flags given")
    parser.add_argument("--sarif", type=Path, default=None, help="write the violations as a SARIF document here")
    args = parser.parse_args(argv)

    rules: list[Rule] = []
    if args.fail_on_downgrade:
        rules.append(NoDowngrades())
    if args.fail_on_removal:
        rules.append(NoRemovals())
    if args.max_added is not None:
        rules.append(MaxAdded(limit=args.max_added))
    if args.forbid_licence:
        rules.append(NoNewLicences(forbidden=tuple(args.forbid_licence)))
    policy = Policy(rules=tuple(rules)) if args.no_default_policy else _with_defaults(rules)

    try:
        before = load_sbom(args.before)
        after = load_sbom(args.after)
    except (OSError, ValueError) as error:
        print(f"cannot read the bills of materials: {error}", file=sys.stderr)
        return 2

    diff = diff_sboms(before, after)
    print(diff.summary())
    for component in diff.added:
        print(f"added     {component.name} {component.version}")
    for component in diff.removed:
        print(f"removed   {component.name} {component.version}")
    for change in diff.changed:
        print(str(change))

    violations = policy.evaluate(diff)
    if args.sarif is not None:
        import json

        from sbomdiff.sarif import to_sarif

        document = to_sarif(diff, violations, sbom_uri=str(args.after))
        try:
            args.sarif.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        except OSError as error:
            print(f"cannot write SARIF: {error}", file=sys.stderr)
            return 2
        print(f"wrote {args.sarif}")
    for violation in violations:
        print(f"VIOLATION {violation}", file=sys.stderr)
    return 1 if violations else 0


def _with_defaults(rules: list[Rule]) -> Policy:
    """The default rules plus whatever the caller added, without duplicating a rule that is already there."""
    combined = list(default_policy().rules)
    names = {rule.name for rule in combined}
    combined.extend(rule for rule in rules if rule.name not in names)
    return Policy(rules=tuple(combined))


if __name__ == "__main__":
    raise SystemExit(main())
