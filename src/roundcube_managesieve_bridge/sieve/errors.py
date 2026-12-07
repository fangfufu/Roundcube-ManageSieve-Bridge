"""Exceptions raised during Sieve parsing, validation, and lowering."""

from __future__ import annotations


class SieveCompileError(Exception):
    """Base error for Sieve lexical, syntax, and Roundcube lowering errors."""

    def __init__(self, line: int | None, message: str) -> None:
        self.line = line
        self.message = message
        text = f"line {line}: {message}" if line is not None else message
        super().__init__(text)


class SieveParseError(SieveCompileError):
    """Raised when Sieve source text violates RFC 5228 lexical/grammar rules."""


class SieveUnsupportedError(SieveCompileError):
    """Raised when a Sieve construct cannot be faithfully represented."""
