"""Exceptions for RFC 5804 ManageSieve wire parsing and SASL decoding."""

from __future__ import annotations


class ProtocolError(Exception):
    """Base exception for ManageSieve protocol violations."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        fatal: bool = False,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.fatal = fatal


class LineTooLongError(ProtocolError):
    """Raised when a command line exceeds ``MAX_LINE_LENGTH``."""


class LiteralTooLargeError(ProtocolError):
    """Raised when a literal octet count exceeds ``max_script_size``."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="QUOTA", fatal=True)


class InvalidUtf8Error(ProtocolError):
    """Raised when client input is not valid UTF-8."""


class SyntaxProtocolError(ProtocolError):
    """Raised when a client command violates RFC 5804 grammar."""


class SaslError(ProtocolError):
    """Raised when SASL PLAIN decoding or validation fails."""
