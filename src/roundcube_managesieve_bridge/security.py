"""Security helpers: in-memory credential wiping, redaction, and checks."""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(_pass=)[^\s&\"']+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r'(AUTHENTICATE\s+"PLAIN"\s+)"?[^"\r\n]+"?',
            re.IGNORECASE,
        ),
        r'\1"[REDACTED]"',
    ),
    (
        re.compile(r"(roundcube_sessid=)[^\s;\"']+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(roundcube_sessauth=)[^\s;\"']+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(X-Roundcube-Request:\s*)[^\r\n\"']+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)


@dataclass(slots=True)
class SecretCredentials:
    """In-memory credentials that wipe the password buffer on teardown."""

    username: str
    password_bytes: bytearray

    def password_text(self) -> str:
        """Return the password decoded as UTF-8 text."""
        return self.password_bytes.decode("utf-8")

    def wipe(self) -> None:
        """Overwrite password octets with zeros and clear the buffer."""
        for index in range(len(self.password_bytes)):
            self.password_bytes[index] = 0
        self.password_bytes.clear()

    def __repr__(self) -> str:
        return "SecretCredentials(username='***')"

    def __str__(self) -> str:
        return self.__repr__()


def redact_sensitive_text(text: str) -> str:
    """Scrub passwords, SASL tokens, cookies, and CSRF tokens from text."""
    redacted = text
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class RedactingFilter(logging.Filter):
    """Logging filter that redacts sensitive credentials from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Redact sensitive values from the formatted log message."""
        message = record.getMessage()
        record.msg = redact_sensitive_text(message)
        record.args = None
        return True


def is_loopback_host(host: str) -> bool:
    """Return True if *host* refers to a local loopback interface."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return address.is_loopback
