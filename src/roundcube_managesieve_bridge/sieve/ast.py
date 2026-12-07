"""RFC 5228 Sieve abstract syntax tree node definitions."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class StringLiteral:
    """Quoted or multi-line Sieve string literal."""

    value: str
    line: int
    is_multiline: bool = False


@dataclass(frozen=True, slots=True)
class StringList:
    """Bracketed Sieve string list ``[ "a", "b" ]``."""

    items: tuple[StringLiteral, ...]
    line: int


@dataclass(frozen=True, slots=True)
class NumberLiteral:
    """RFC 5228 integer literal with optional ``K``/``M``/``G`` quantifier."""

    value: int
    raw: str
    line: int


@dataclass(frozen=True, slots=True)
class TagArgument:
    """RFC 5228 ``:tag`` argument."""

    name: str
    line: int


ArgumentNode = StringLiteral | StringList | NumberLiteral | TagArgument


@dataclass(frozen=True, slots=True)
class TestNode:
    """RFC 5228 Sieve test expression."""

    name: str
    arguments: tuple[ArgumentNode, ...]
    subtests: tuple[TestNode, ...]
    line: int


@dataclass(frozen=True, slots=True)
class CommandNode:
    """RFC 5228 Sieve command or control-flow statement."""

    name: str
    arguments: tuple[ArgumentNode, ...]
    test: TestNode | None
    block: tuple[CommandNode, ...] | None
    line: int
    rule_name: str | None = None
    is_roundcube_disabled: bool = False


@dataclass(frozen=True, slots=True)
class ScriptNode:
    """Top-level parsed Sieve script."""

    commands: tuple[CommandNode, ...]
    has_leading_comments: bool = False
