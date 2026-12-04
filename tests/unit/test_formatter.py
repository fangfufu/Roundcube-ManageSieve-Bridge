"""Unit tests for RFC 5804 wire-response formatter."""

from __future__ import annotations

from roundcube_managesieve_bridge.protocol.formatter import (
    format_bye,
    format_listscripts,
    format_no,
    format_ok,
    format_script_response,
    serialise_capabilities,
)
from roundcube_managesieve_bridge.roundcube.models import ScriptSet


def test_serialise_capabilities_tls_states() -> None:
    pre_tls = serialise_capabilities(
        sieve_extensions=["fileinto", "reject"],
        starttls_available=True,
        sasl_plain_allowed=False,
    )
    assert b'"IMPLEMENTATION" "Roundcube-ManageSieve-Bridge"\r\n' in pre_tls
    assert b'"SASL" ""\r\n' in pre_tls
    assert b'"STARTTLS"\r\n' in pre_tls
    assert b'"VERSION" "1.0"\r\n' in pre_tls
    assert pre_tls.endswith(b"OK\r\n")

    post_tls = serialise_capabilities(
        sieve_extensions=["fileinto"],
        starttls_available=False,
        sasl_plain_allowed=True,
    )
    assert b'"SASL" "PLAIN"\r\n' in post_tls
    assert b'"STARTTLS"\r\n' not in post_tls


def test_format_script_response_normalises_crlf_and_empty() -> None:
    empty = format_script_response("")
    assert empty == b"{0}\r\n\r\nOK\r\n"

    utf8_script = "require [];\n# £\n"
    wire = format_script_response(utf8_script)
    expected_body = b"require [];\r\n# \xc2\xa3\r\n"
    assert wire == (
        f"{{{len(expected_body)}}}\r\n".encode("ascii")
        + expected_body
        + b"\r\nOK\r\n"
    )


def test_format_listscripts_and_responses() -> None:
    listed = format_listscripts(
        [ScriptSet("main", True), ScriptSet('alt"1', False)]
    )
    assert listed == (
        b'"main" ACTIVE\r\n"alt\\"1"\r\nOK "Listscripts completed"\r\n'
    )
    assert format_ok(code='TAG "t1"', message="Done") == (
        b'OK (TAG "t1") "Done"\r\n'
    )
    assert format_bye(code="TRYLATER", message="Bye") == (
        b'BYE (TRYLATER) "Bye"\r\n'
    )


def test_format_no_single_and_multiline() -> None:
    single = format_no(code="ACTIVE", message="Active script")
    assert single == b'NO (ACTIVE) "Active script"\r\n'

    multi = format_no(message="line 1: err1\nline 2: err2")
    expected_payload = b"line 1: err1\r\nline 2: err2"
    assert multi == (
        f"NO {{{len(expected_payload)}}}\r\n".encode("ascii")
        + expected_payload
        + b"\r\n"
    )
