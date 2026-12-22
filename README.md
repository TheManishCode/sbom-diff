# sbom-diff

Diff two CycloneDX bills of materials and say which way every version moved.

A supply-chain review asks one question: what changed between the build we shipped and the build we are about to ship?
The tools that answer it usually answer "42 packages changed", which is a count, not a review. The part a person needs is
the direction - what was added, what was removed, and what went backwards.

## What it does

```
$ sbom-diff before.json after.json
1 added, 1 removed, 2 changed (0 downgraded)
```

and, per change, the direction:

```
upgrade   requests 2.31.0 -> 2.32.3
upgrade   urllib3 2.0.7 -> 2.2.1
```

A downgrade is called a downgrade, and a version pair that cannot be ordered honestly - a git sha, a date, a floating tag
- is reported as unordered rather than given an arrow pointing the wrong way.

## Using it in a build

```
python -m sbom-diff before.json after.json --fail-on-downgrade --fail-on-removal --forbid-licence GPL-3.0-only
```

Exit codes are the interface: 0 when the policy passes, 1 when it does not, 2 when an input could not be read. A tool that
reports a policy failure with exit 0 cannot fail a build, which makes it a report nobody reads.

`--sarif results.sarif` writes the same violations as a SARIF 2.1.0 document, which is the format code scanning
consumes: the violation then appears as an annotation on the pull request that introduced it, which is the only moment
anyone can still do something cheap about it. A policy that only prints to a log is read by whoever opens the log.

The default policy is the one that is almost always right - nothing backwards, nothing removed, no GPL-3.0-only or
AGPL-3.0-only arriving - and every rule can be switched off with `--no-default-policy` when a repository genuinely means
to do something else.

## Design notes

**The diff keys on package identity, not on the purl.** A purl carries its version, so indexing a bill of materials by
purl turns every upgrade into one package removed and another added. That is the bug this repository found in itself: the
first version reported two changed packages as four additions and removals, and the test that caught it is the one that
asserts an upgrade and a downgrade are told apart.

**Refusing beats guessing.** A component with no version cannot have its change detected, so it is an error rather than a
silently unmonitored package. The same package appearing at two versions in one document is an error, because there is no
honest diff to produce.

**Unordered is a real answer.** `2.0.0-rc1 -> 2.0.0` is an upgrade because a prerelease precedes its release. `sha-abc` to
`sha-def` is not an ordering at all, and the report says so instead of inventing one.

## Development

```
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && python -m pytest -q
```
