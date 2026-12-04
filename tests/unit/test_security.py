"""Unit tests for security primitives: wiping, redaction, and loopback."""

from __future__ import annotations

import logging

from roundcube_managesieve_bridge.security import (
    RedactingFilter,
    SecretCredentials,
    is_loopback_host,
    redact_sensitive_text,
)


def test_secret_credentials_wipe_and_repr() -> None:
    creds = SecretCredentials(
        username="alice@example.test",
        password_bytes=bytearray(b"s3cr3t-password"),
    )
    assert creds.password_text() == "s3cr3t-password"
    assert repr(creds) == "SecretCredentials(username='***')"
    assert "alice" not in str(creds)
    assert "s3cr3t" not in str(creds)

    creds.wipe()
    assert len(creds.password_bytes) == 0


def test_redacting_filter_scrubs_secrets() -> None:
    raw = (
        "POST _user=alice&_pass=supersecret "
        'AUTHENTICATE "PLAIN" dXNlcgBwYXNz '
        "Cookie: roundcube_sessid=abc123; roundcube_sessauth=xyz987 "
        "X-Roundcube-Request: tok12345"
    )
    redacted = redact_sensitive_text(raw)
    assert "supersecret" not in redacted
    assert "dXNlcgBwYXNz" not in redacted
    assert "abc123" not in redacted
    assert "xyz987" not in redacted
    assert "tok12345" not in redacted

    record = logging.LogRecord(
        name="test",
        level=logging.DEBUG,
        pathname=__file__,
        lineno=1,
        msg="Header X-Roundcube-Request: %s",
        args=("secret-csrf",),
        exc_info=None,
    )
    filt = RedactingFilter()
    assert filt.filter(record) is True
    assert "secret-csrf" not in str(record.msg)
    assert record.args is None


def test_is_loopback_host() -> None:
    assert is_loopback_host("127.0.0.1") is True
    assert is_loopback_host("127.0.1.1") is True
    assert is_loopback_host("::1") is True
    assert is_loopback_host("[::1]") is True
    assert is_loopback_host("localhost") is True
    assert is_loopback_host("0.0.0.0") is False  # noqa: S104
    assert is_loopback_host("192.168.1.10") is False
    assert is_loopback_host("mail.example.test") is False
