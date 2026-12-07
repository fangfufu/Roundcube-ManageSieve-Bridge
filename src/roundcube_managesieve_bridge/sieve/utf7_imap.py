"""Pure-Python RFC 3501 section 5.1.3 IMAP Modified UTF-7 codec."""

from __future__ import annotations

import base64


def _encode_modified_utf7_chunk(chunk: str) -> str:
    utf16_bytes = chunk.encode("utf-16-be")
    b64 = base64.b64encode(utf16_bytes).decode("ascii").rstrip("=")
    return "&" + b64.replace("/", ",") + "-"


def encode_utf7_imap(text: str) -> str:
    """Encode Unicode mailbox name into IMAP Modified UTF-7."""
    out: list[str] = []
    non_ascii: list[str] = []

    def flush_non_ascii() -> None:
        if non_ascii:
            out.append(_encode_modified_utf7_chunk("".join(non_ascii)))
            non_ascii.clear()

    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            flush_non_ascii()
            if ch == "&":
                out.append("&-")
            else:
                out.append(ch)
        else:
            non_ascii.append(ch)

    flush_non_ascii()
    return "".join(out)


def decode_utf7_imap(text: str) -> str:
    """Decode IMAP Modified UTF-7 mailbox name into Unicode."""
    out: list[str] = []
    idx = 0
    length = len(text)

    while idx < length:
        ch = text[idx]
        if ch != "&":
            out.append(ch)
            idx += 1
            continue

        end = text.find("-", idx + 1)
        if end == -1:
            raise ValueError(
                f"Unterminated Modified UTF-7 sequence in {text!r}"
            )
        if end == idx + 1:
            out.append("&")
            idx = end + 1
            continue

        b64_part = text[idx + 1 : end].replace(",", "/")
        pad = (-len(b64_part)) % 4
        padded = b64_part + ("=" * pad)
        try:
            raw = base64.b64decode(padded.encode("ascii"), validate=True)
            out.append(raw.decode("utf-16-be"))
        except Exception as exc:
            raise ValueError(
                f"Invalid Modified UTF-7 sequence in {text!r}"
            ) from exc
        idx = end + 1

    return "".join(out)
