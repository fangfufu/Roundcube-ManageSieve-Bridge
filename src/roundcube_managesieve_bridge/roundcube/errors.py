"""Exceptions raised by the Roundcube adapter."""

from __future__ import annotations

from roundcube_managesieve_bridge.roundcube.models import SieveDiagnostic


class RoundcubeError(Exception):
    """Base exception for Roundcube client and parser failures."""


class RoundcubeAuthError(RoundcubeError):
    """Raised when Roundcube rejects user credentials."""


class RoundcubeSessionExpiredError(RoundcubeError):
    """Raised when the upstream Roundcube session cannot be renewed."""


class RoundcubeUpstreamSieveError(RoundcubeError):
    """Raised when Roundcube cannot connect to its backend Sieve server."""


class RoundcubeParseError(RoundcubeError):
    """Raised when Roundcube HTML or JSON output cannot be parsed."""


class ScriptNotFoundError(RoundcubeError):
    """Raised when a requested Sieve script does not exist."""


class ScriptAlreadyExistsError(RoundcubeError):
    """Raised when a target script name already exists."""


class ScriptActiveError(RoundcubeError):
    """Raised when attempting to delete an active Sieve script."""


class RawEditorDisabledError(RoundcubeError):
    """Raised when Roundcube has ``managesieve_raw_editor`` disabled."""


class SieveSyntaxError(RoundcubeError):
    """Raised when Roundcube/Sieve rejects script syntax."""

    def __init__(
        self,
        diagnostics: list[SieveDiagnostic],
        fallback_message: str = "Sieve script validation failed",
    ) -> None:
        self.diagnostics = diagnostics
        self.fallback_message = fallback_message
        summary = (
            "\n".join(d.format_line() for d in diagnostics)
            if diagnostics
            else fallback_message
        )
        super().__init__(summary)
