"""Domain models for Roundcube ManageSieve responses and state."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ScriptSet:
    """Represents a single Sieve script set on the server."""

    name: str
    active: bool


@dataclass(frozen=True, slots=True)
class RuleSummary:
    """Represents a single filter rule entry in a Roundcube script set."""

    fid: int
    name: str
    disabled: bool


@dataclass(frozen=True, slots=True)
class FormCapabilities:
    """Capabilities extracted from Roundcube's filter editor HTML."""

    extensions: frozenset[str] = frozenset()
    redirect_domains: tuple[str, ...] = ()
    notify_methods: tuple[str, ...] = ("mailto",)


@dataclass(frozen=True, slots=True)
class SieveDiagnostic:
    """Represents a Sieve compiler diagnostic reported by Roundcube."""

    line: int | None
    message: str

    def format_line(self) -> str:
        """Format diagnostic as a human-readable line."""
        if self.line is not None:
            return f"line {self.line}: {self.message}"
        return self.message


@dataclass(slots=True)
class RoundcubeEnv:
    """Parsed fields from Roundcube's ``rcmail.set_env(...)`` payload."""

    request_token: str | None = None
    filtersets: dict[str, str] = field(default_factory=dict)
    currentset: str | None = None
    raw_sieve_editor: bool = False
    disabled_actions: frozenset[str] = frozenset()
    no_set_list: bool = False
    filter_conn_error: bool = False
    sieve_errors: list[SieveDiagnostic] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class LoginPageData:
    """Extracted CSRF token and optional host from Roundcube's login page."""

    token: str
    host: str | None = None


@dataclass(slots=True)
class JsonActionResponse:
    """Parsed JSON response from a Roundcube ``_remote=1`` AJAX request."""

    action: str | None
    env: RoundcubeEnv
    exec_js: str
    is_session_expired: bool
    display_messages: list[tuple[str, str]]
