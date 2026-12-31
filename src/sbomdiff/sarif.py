"""Write policy violations in SARIF 2.1.0 for a separate code-scanning upload.

Each result points to the after-SBOM, which is the document used for the review.
"""

from __future__ import annotations

from typing import Any

from sbomdiff.allowances import Allowance
from sbomdiff.diff import Diff
from sbomdiff.policy import Violation

__all__ = ["SARIF_VERSION", "to_sarif"]

SARIF_VERSION = "2.1.0"
_HELP_URI = "https://github.com/TheManishCode/sbom-diff#using-it-in-a-build"


def to_sarif(
    diff: Diff,
    violations: list[Violation],
    *,
    tool_version: str = "0.1.0",
    sbom_uri: str = "sbom.json",
    allowances_file: str | None = None,
    stale_allowances: list[Allowance] | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from the violations a policy found."""
    rule_ids = sorted({violation.rule for violation in violations})
    rules = [
        {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": _describe(rule_id)},
            "helpUri": _HELP_URI,
        }
        for rule_id in rule_ids
    ]
    results = [
        {
            "ruleId": violation.rule,
            "level": "error",
            "message": {"text": violation.detail},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": sbom_uri},
                    }
                }
            ],
        }
        for violation in violations
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sbom-diff",
                        "version": tool_version,
                        "informationUri": _HELP_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "summary": diff.summary(),
                    "allowances": allowances_file,
                    # An allowance that matched nothing suppressed nothing: the run records it so a code-scanning
                    # consumer sees the line that outlived its change, not only a reader of stderr.
                    "stale_allowances": [str(entry) for entry in stale_allowances or []],
                },
            }
        ],
    }


def _describe(rule_id: str) -> str:
    descriptions = {
        "no-downgrades": "A dependency version moved backwards.",
        "no-removals": "A dependency that was present is gone.",
        "max-added": "More dependencies arrived than the policy allows.",
        "no-new-licences": "A newly added dependency carries a licence the policy forbids.",
        "licence-changed": "A dependency's declared licensing changed.",
        "republished": "A dependency keeps its version but its declared digests changed.",
    }
    return descriptions.get(rule_id, rule_id)
