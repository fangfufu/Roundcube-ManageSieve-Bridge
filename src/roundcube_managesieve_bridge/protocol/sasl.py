"""RFC 4616 SASL PLAIN credential decoder."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass

from roundcube_managesieve_bridge.protocol.errors import SaslError


@dataclass(slots=True)
class SaslPlainIdentity:
    """Decoded SASL PLAIN identity with mutable password buffer."""

    authzid: str
    authcid: str
    password: bytearray


def decode_sasl_plain(b64_payload: str) -> SaslPlainIdentity:
    """Decode and validate an RFC 4616 SASL PLAIN Base64 payload."""
    try:
        raw = base64.b64decode(
            b64_payload.encode("ascii"),
            validate=True,
        )
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise SaslError("Malformed SASL PLAIN Base64 payload") from exc

    parts = raw.split(b"\x00")
    if len(parts) != 3:
        raise SaslError("SASL PLAIN payload must contain exactly 3 fields")

    authzid_bytes, authcid_bytes, passwd_bytes = parts
    try:
        authzid = authzid_bytes.decode("utf-8", errors="strict")
        authcid = authcid_bytes.decode("utf-8", errors="strict")
        passwd_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SaslError("SASL PLAIN fields must be valid UTF-8") from exc

    if not authcid or not passwd_bytes:
        raise SaslError("Username and password must be non-empty")

    if authzid and authzid != authcid:
        raise SaslError("Proxy authorisation is not supported")

    return SaslPlainIdentity(
        authzid=authzid,
        authcid=authcid,
        password=bytearray(passwd_bytes),
    )
