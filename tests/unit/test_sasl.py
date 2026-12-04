"""Unit tests for RFC 4616 SASL PLAIN decoding."""

from __future__ import annotations

import base64

import pytest

from roundcube_managesieve_bridge.protocol.errors import SaslError
from roundcube_managesieve_bridge.protocol.sasl import decode_sasl_plain


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def test_valid_sasl_plain_variants() -> None:
    ident1 = decode_sasl_plain(_b64(b"\x00alice\x00s3cr3t"))
    assert ident1.authzid == ""
    assert ident1.authcid == "alice"
    assert ident1.password == bytearray(b"s3cr3t")

    ident2 = decode_sasl_plain(_b64(b"alice\x00alice\x00p@ss-\xc2\xa3"))
    assert ident2.authzid == "alice"
    assert ident2.authcid == "alice"
    assert ident2.password.decode("utf-8") == "p@ss-£"


@pytest.mark.parametrize(
    "payload",
    [
        "not-valid-base64!!!",
        _b64(b"alice\x00secret"),  # missing NUL
        _b64(b"\x00alice\x00sec\x00ret"),  # extra NUL
        _b64(b"other\x00alice\x00secret"),  # mismatched authzid
        _b64(b"\x00\x00secret"),  # empty authcid
        _b64(b"\x00alice\x00"),  # empty password
        _b64(b"\x00alice\x00\xff\xfe"),  # invalid UTF-8
    ],
)
def test_invalid_sasl_plain_rejected(payload: str) -> None:
    with pytest.raises(SaslError):
        decode_sasl_plain(payload)
