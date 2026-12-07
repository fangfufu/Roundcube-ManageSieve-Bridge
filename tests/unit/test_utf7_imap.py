"""Unit tests for the RFC 3501 Modified UTF-7 IMAP codec."""

from __future__ import annotations

import pytest

from roundcube_managesieve_bridge.sieve.utf7_imap import (
    decode_utf7_imap,
    encode_utf7_imap,
)


@pytest.mark.parametrize(
    ("unicode_name", "expected_utf7"),
    [
        ("INBOX", "INBOX"),
        ("Archive/2026", "Archive/2026"),
        ("Tom & Jerry", "Tom &- Jerry"),
        ("Büro", "B&APw-ro"),
        ("Büro & Co", "B&APw-ro &- Co"),
        ("日本語", "&Z,W machine-" if False else "&ZeVnLIqe-"),
        ("Équipe/Tâches", "&AMk-quipe/T&AOI-ches"),
    ],
)
def test_utf7_imap_roundtrip(unicode_name: str, expected_utf7: str) -> None:
    encoded = encode_utf7_imap(unicode_name)
    assert encoded == expected_utf7
    assert decode_utf7_imap(encoded) == unicode_name


def test_utf7_imap_invalid_sequences() -> None:
    with pytest.raises(ValueError, match="Unterminated"):
        decode_utf7_imap("Folder&ABC")
    with pytest.raises(ValueError, match="Invalid"):
        decode_utf7_imap("Folder&@@@!-")
