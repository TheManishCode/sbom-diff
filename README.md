# sbom-diff

Diff two CycloneDX bills of materials and say which way every version moved.

A supply-chain review asks one question: what changed between the build we shipped and the build we are about to ship?
The tools that answer it usually answer "42 packages changed", which is a count, not a review. The part a person needs is
the direction - what was added, what was removed, and what went backwards.

## What it does

```
$ pip install .
$ sbom-diff tests/fixtures/before.json tests/fixtures/after.json
1 added, 1 removed, 2 changed (0 downgraded)
```

and, per change, the direction:

```
upgrade   requests 2.31.0 -> 2.32.3
upgrade   urllib3 2.0.7 -> 2.2.1
```

PyPI package URLs use PEP 440 precedence, including epochs, prereleases, post releases and local versions. Invalid
PyPI versions stay unordered. Other package types fall back to dotted versions with SemVer-style precedence: prerelease identifiers that are all digits compare numerically, and
build metadata does not affect precedence. Versions with equal precedence, such as changes to build metadata alone,
are reported as unordered. Formats outside the applicable scheme, such as floating tags, stay unordered. This compares versions, not dependency
constraints or installability.

## Using it in a build

```
sbom-diff before.json after.json --sarif results.sarif
```

`python -m sbomdiff` is equivalent if you prefer module invocation. Exit status is `0` for a passing policy, `1` for a
policy violation, and `2` for invalid inputs, a report that could not be written, or command misuse. The fixture example above exits `1`
because `pyyaml` was removed.

`--allowances FILE` names changes a reviewer has already decided about, so a policy can stay strict and still pass a
build it was right about. One entry per line, `kind identity [reason]`, where the kind is `add`, `remove`, `downgrade`,
`change`, `licence`, `digest` or `dependency`, the identity is a purl without its version, and the reason is free text:

```
# approved by the security review on 12 Dec
remove pkg:pypi/pyyaml   # replaced by a vendored copy
```

An allowance suppresses that one named change from the verdict and is printed in the report as `allowed   ...`, in the
JSON `allowed` array and in the Markdown comment, so the exception is visible rather than silent. The JSON report also
names the file it applied in `allowances_file` (null when none was given), and the Markdown comment carries the same line,
because the artifact outlives the run and the file is the only record of why a violation is absent. An allowance that
matches nothing suppresses nothing, and is reported on stderr as stale: it is a line to delete, and left silent it
accumulates while nobody notices that the exception it was written for is gone. `--fail-on-stale-allowance` turns that
warning into exit `1`, so a pipeline that keeps its allowances tight hears about the dead line instead of a log. `downgrade` covers a version that moved backwards and `change` covers a change in any other direction, so
allowing one does not allow the other.

Use `--format markdown` to get the same diff as a review comment: a summary line, one table row per added, removed or
changed component, the licence, digest and dependency changes as a list, and the violations that failed the build.
A change whose versions have no ordering is called `unordered` in the table, the same word the JSON uses. Component
names come out of the bill of materials, so they are escaped before they reach a table cell - a name holding a
pipe or a newline would otherwise break the table it sits in.

Use `--format json` to get one JSON document on stdout, even when policy checks fail with exit `1`. The document
includes `schema_version: 4`, counts in `summary`, the `added`, `removed`, `changed`, `licence_changed`, `digest_changed`,
`dependency_added` and `dependency_removed` records, and rule IDs and details in `violations`. Diagnostics stay on stderr. JSON output and `--sarif` can be used together.

The command writes `results.sarif` before returning a policy failure. It does not upload the file or create a pull
request annotation. If you use code scanning, configure the upload separately and let it run even when the policy step
fails. The location in each result is the after-SBOM path passed on the command line, not a dependency's source file. When
`--allowances` was used, the run's `properties.allowances` names the file, so an upload that no longer reports a
violation says which file silenced it, and `properties.stale_allowances` lists the entries that matched nothing.

The default policy rejects downgrades, removals and new components carrying GPL-3.0-only or AGPL-3.0-only.
Repeat `--forbid-licence` to add licences to that list. With `--no-default-policy`, only the rules explicitly selected on
the command line apply. Licence bans check each individually declared licence and SPDX expression on added components;
they do not detect licence changes on components already present.

Pass `--fail-on-licence-change` to make a licence change fail the build. It is off by default, because a project that
relabels a licence on purpose would otherwise fail every build until it edits its policy.

Pass `--fail-on-republished` to make that a build failure. It is off by default, because many generators omit hashes
or rebuild them per platform, and a gate that fails on that gets turned off rather than fixed.

A hash that changes under an unchanged version means the artifact was republished: the same name and version now names
different bytes. Those are reported as `digest` lines, in the JSON `digest_changed` records with the full values, and as
a warning on stderr, because it is the one change where "same version" is not reassurance. Digests are compared as
upper-cased algorithm plus lower-cased value, sorted, so order and case are not changes; a document that declares no
hashes is not reported as changed.

A document can name the component it describes (`metadata.component`). When both documents name one, the text output
ends with `subject   shop 1.2.0 -> shop 1.3.0`, the JSON report carries both under `subject`, and two documents that
describe different things produce a warning on stderr, because diffing the wrong two SBOMs otherwise reads as a clean
result. Documents that leave the metadata out are still diffed.

A licence can change without the version moving: a republished artifact, a corrected manifest, or a project that
relicensed between two builds of the same release. Those show up as `licence` lines and in the JSON `licence_changed`
records, for components present in both documents, whether or not the version also changed. Reordering the same
declarations is not a change. `schema_version` moved to `2` when these records were added, to `3` when the
dependency-edge records were, and to `4` when the `stale_allowances` records were: an allowance that matched nothing
suppressed nothing, and the JSON and the comment now say so instead of leaving it on stderr alone.

SPDX expressions are read as written: `AND` needs every term, so one banned term is a violation, while `OR` is a choice,
so it is only a violation when every option is banned. `X WITH Y` is still X with an exception attached, so a ban on X
catches it. An expression the parser cannot read is treated as one opaque label and compared whole. This is a policy
reading, not legal advice.

## Design notes

### Who brought it in

The inventory says a package is present. The dependency graph says which package pulled it in, and a component that keeps
its version while gaining or losing a dependency is not the component that shipped. When a document carries a
`dependencies` array, each entry's `ref` is resolved to a component through its `bom-ref`, and the resulting edges are
compared for every component the two documents both list:

```
depends   requests -> urllib3 2.2.1
no longer chardet -> urllib3 2.0.7
```

Edges are compared only for components present in both documents, because a package that arrived or left is already
reported once with everything under it. An entry whose `ref` names something the inventory does not list is dropped
rather than reported: generators commonly put the document's own root component there, and its dependency list is the
inventory the diff already covers. A `bom-ref` claimed by two different components is an error, because the graph cannot
be read from a document that does not say which component a ref means. Documents without a `dependencies` array are
diffed as before, with no edge records. This compares declared edges, not resolved installations, and it does not follow
transitive edges that neither document declares.

Pass `--fail-on-dependency-change` to make an edge change fail the build. It is off by default, because a generator that
resolves a different but equivalent graph between two builds would otherwise fail every build.

**The diff keys on package identity, not on the purl.** A purl carries its version, so indexing a bill of materials by
purl turns every upgrade into one package removed and another added. Identity strips only the version and retains
qualifiers and subpaths as written; it does not canonicalize package URLs. The diff includes nested entries under the
root `components` inventory. It reads the separate dependency graph as declared edges, which is a different question from the inventory and is
reported separately, and it does not compare the metadata component's own fields. That is the bug this repository found in itself: the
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
