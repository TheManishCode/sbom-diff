"""SPDX licence expressions, read far enough to answer one question for a policy.

A CycloneDX component can declare its licensing as a licence id, or as an SPDX expression such as
``MIT OR GPL-3.0-only``. A policy that bans a licence has to read the expression, because the text
``GPL-3.0-only`` inside it is not the same claim as a component that is only GPL-3.0-only: under ``OR``
the licensee picks, under ``AND`` every term applies. Comparing the whole string against a banned id
would miss every compound declaration, which is the quiet way a ban stops working.

The reading is deliberately narrow. ``AND`` binds tighter than ``OR``, parentheses regroup, and ``WITH``
carries an exception. An expression this parser cannot read is not guessed at: the caller falls back to
treating the text as one opaque licence label.
"""

from __future__ import annotations

import re
from typing import cast

__all__ = ["ExpressionError", "forbidden_in", "parse"]

_TOKEN = re.compile(r"\s*(?:([()])|([A-Za-z0-9][A-Za-z0-9.+-]*))")
_OPERATORS = frozenset({"AND", "OR", "WITH"})
Node = tuple[object, ...]


class ExpressionError(ValueError):
    """The text is not an SPDX licence expression."""


def _tokens(text: str) -> list[str]:
    tokens: list[str] = []
    position = 0
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None:
            raise ExpressionError(f"unexpected {text[position:]!r}")
        tokens.append(match.group(1) or match.group(2))
        position = match.end()
    return tokens


def parse(text: str) -> Node:
    """The expression as nested tuples: ``("licence", id)``, ``("with", id, exception)``, ``("and"|"or", children)``."""
    tokens = _tokens(text.strip())
    if not tokens:
        raise ExpressionError("empty expression")
    node, rest = _or(tokens)
    if rest:
        raise ExpressionError(f"unexpected {rest[0]!r}")
    return node


def _or(tokens: list[str]) -> tuple[Node, list[str]]:
    node, rest = _and(tokens)
    children = [node]
    while rest and rest[0] == "OR":
        node, rest = _and(rest[1:])
        children.append(node)
    return (children[0] if len(children) == 1 else ("or", tuple(children))), rest


def _and(tokens: list[str]) -> tuple[Node, list[str]]:
    node, rest = _atom(tokens)
    children = [node]
    while rest and rest[0] == "AND":
        node, rest = _atom(rest[1:])
        children.append(node)
    return (children[0] if len(children) == 1 else ("and", tuple(children))), rest


def _atom(tokens: list[str]) -> tuple[Node, list[str]]:
    if not tokens:
        raise ExpressionError("expression ends where a licence was expected")
    head, rest = tokens[0], tokens[1:]
    if head == "(":
        node, rest = _or(rest)
        if not rest or rest[0] != ")":
            raise ExpressionError("unbalanced parenthesis")
        return node, rest[1:]
    if head == ")" or head in _OPERATORS:
        raise ExpressionError(f"unexpected {head!r}")
    if rest and rest[0] == "WITH":
        if len(rest) < 2 or rest[1] in _OPERATORS or rest[1] in {"(", ")"}:
            raise ExpressionError("WITH needs an exception id")
        return ("with", head, rest[1]), rest[2:]
    return ("licence", head), rest


def forbidden_in(text: str, forbidden: frozenset[str] | tuple[str, ...]) -> str | None:
    """The banned licence this declaration still requires, or None.

    ``AND`` needs every term, so one banned term is enough. ``OR`` is a choice, so it is only a problem when
    every option is banned. ``X WITH Y`` is still X with an exception attached, so a ban on X catches it.
    Text that is not an expression is compared as one label, which is how a plain licence id is read too.
    """
    banned = frozenset(forbidden)
    try:
        tree = parse(text)
    except ExpressionError:
        return text if text in banned else None
    return _offender(tree, banned)


def _offender(node: Node, banned: frozenset[str]) -> str | None:
    kind = node[0]
    if kind == "licence":
        return str(node[1]) if node[1] in banned else None
    if kind == "with":
        base = str(node[1])
        return f"{base} WITH {node[2]}" if base in banned else None
    children = cast("tuple[Node, ...]", node[1])
    if kind == "and":
        for child in children:
            found = _offender(child, banned)
            if found is not None:
                return found
        return None
    offenders = []
    for child in children:
        found = _offender(child, banned)
        if found is None:
            return None
        offenders.append(found)
    return offenders[0] if offenders else None
