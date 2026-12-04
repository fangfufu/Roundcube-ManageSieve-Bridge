"""RFC 5804 ManageSieve wire-response formatter."""

from __future__ import annotations

from collections.abc import Sequence

from roundcube_managesieve_bridge.protocol.constants import (
    IMPLEMENTATION_NAME,
    PROTOCOL_VERSION,
)
from roundcube_managesieve_bridge.roundcube.models import ScriptSet


def escape_quoted(text: str) -> str:
    """Escape backslashes and double quotes for an RFC 5804 quoted string."""
    return text.replace("\\", "\\\\").replace('"', '\\"')


def format_quoted_or_literal(text: str) -> bytes:
    """Format *text* as a quoted string or ``{N}\\r\\n`` literal-s2c."""
    if "\r" in text or "\n" in text or "\x00" in text:
        normalised = text.replace("\r\n", "\n").replace("\n", "\r\n")
        raw = normalised.encode("utf-8")
        return f"{{{len(raw)}}}\r\n".encode("ascii") + raw
    return f'"{escape_quoted(text)}"'.encode()


def _format_response(
    status: str,
    code: str | None = None,
    message: str | None = None,
) -> bytes:
    prefix = status.encode("ascii")
    if code:
        prefix += f" ({code})".encode("ascii")
    if message is not None:
        prefix += b" " + format_quoted_or_literal(message)
    return prefix + b"\r\n"


def format_ok(code: str | None = None, message: str | None = None) -> bytes:
    """Format an RFC 5804 ``OK`` response line."""
    return _format_response("OK", code=code, message=message)


def format_no(code: str | None = None, message: str | None = None) -> bytes:
    """Format an RFC 5804 ``NO`` response (quoted or literal-s2c)."""
    return _format_response("NO", code=code, message=message)


def format_bye(code: str | None = None, message: str | None = None) -> bytes:
    """Format an RFC 5804 ``BYE`` response."""
    return _format_response("BYE", code=code, message=message)


def serialise_capabilities(
    *,
    sieve_extensions: Sequence[str],
    starttls_available: bool,
    sasl_plain_allowed: bool,
) -> bytes:
    """Serialise the RFC 5804 ``CAPABILITY`` response block."""
    sasl_value = "PLAIN" if sasl_plain_allowed else ""
    sieve_value = " ".join(sieve_extensions)
    lines: list[bytes] = [
        f'"IMPLEMENTATION" "{escape_quoted(IMPLEMENTATION_NAME)}"\r\n'.encode(),
        f'"SASL" "{sasl_value}"\r\n'.encode("ascii"),
        f'"SIEVE" "{escape_quoted(sieve_value)}"\r\n'.encode(),
    ]
    if starttls_available:
        lines.append(b'"STARTTLS"\r\n')
    lines.append(b'"UNAUTHENTICATE"\r\n')
    lines.append(f'"VERSION" "{PROTOCOL_VERSION}"\r\n'.encode("ascii"))
    lines.append(format_ok())
    return b"".join(lines)


def format_listscripts(scripts: Sequence[ScriptSet]) -> bytes:
    """Serialise ``LISTSCRIPTS`` entries followed by ``OK``."""
    parts: list[bytes] = []
    for script in scripts:
        entry = format_quoted_or_literal(script.name)
        if script.active:
            entry += b" ACTIVE"
        parts.append(entry + b"\r\n")
    parts.append(format_ok(message="Listscripts completed"))
    return b"".join(parts)


def format_script_response(script_text: str) -> bytes:
    """Format ``GETSCRIPT`` body with canonical ``CRLF`` line endings."""
    normalised = script_text.replace("\r\n", "\n").replace("\n", "\r\n")
    raw = normalised.encode("utf-8")
    return f"{{{len(raw)}}}\r\n".encode("ascii") + raw + b"\r\nOK\r\n"
