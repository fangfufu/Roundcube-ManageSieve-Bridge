"""RFC 5804 ManageSieve wire-protocol lexer and literal reader."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

from roundcube_managesieve_bridge.protocol.constants import MAX_LINE_LENGTH
from roundcube_managesieve_bridge.protocol.errors import (
    InvalidUtf8Error,
    LineTooLongError,
    LiteralTooLargeError,
    SyntaxProtocolError,
)

_LITERAL_RE = re.compile(rb"^\{([0-9]+)\+?\}$")


@dataclass(frozen=True, slots=True)
class ParsedCommand:
    """Represents a single parsed ManageSieve command and its arguments."""

    name: str
    args: list[str]


class CommandReader:
    """Byte-accurate RFC 5804 command and literal reader over StreamReader."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        max_script_size: int = 1_048_576,
    ) -> None:
        self._reader = reader
        self._max_script_size = max_script_size

    def has_buffered_bytes(self) -> bool:
        """Return True if unconsumed plaintext bytes sit in StreamReader."""
        buf = getattr(self._reader, "_buffer", b"")
        return len(buf) > 0

    async def read_crlf_line(self) -> bytes | None:
        """Read one line up to ``\\n`` (max 8192 bytes), stripping CRLF."""
        try:
            raw = await self._reader.readuntil(b"\n")
        except asyncio.LimitOverrunError as exc:
            raise LineTooLongError("Command line too long", fatal=True) from exc
        except asyncio.IncompleteReadError as exc:
            if not exc.partial:
                return None
            raise SyntaxProtocolError(
                "Unexpected EOF before line terminator"
            ) from exc

        if len(raw) > MAX_LINE_LENGTH:
            raise LineTooLongError("Command line too long")

        if raw.endswith(b"\r\n"):
            return raw[:-2]
        if raw.endswith(b"\n"):
            return raw[:-1]
        return raw

    def _parse_quoted(self, line: bytes, idx: int) -> tuple[str, int]:
        """Parse a quoted string starting at ``line[idx] == b'\"'[0]``."""
        idx += 1
        out = bytearray()
        length = len(line)
        while idx < length:
            byte = line[idx]
            if byte == 0x22:  # '"'
                try:
                    return out.decode("utf-8", errors="strict"), idx + 1
                except UnicodeDecodeError as exc:
                    raise InvalidUtf8Error("Invalid UTF-8") from exc
            if byte == 0x5C:  # '\\'
                idx += 1
                if idx >= length:
                    raise SyntaxProtocolError("Unterminated escape sequence")
                escaped = line[idx]
                if escaped not in (0x22, 0x5C):
                    raise SyntaxProtocolError("Invalid escape in quoted string")
                out.append(escaped)
                idx += 1
                continue
            if byte in (0x00, 0x0A, 0x0D):
                raise SyntaxProtocolError(
                    "Control character forbidden in quoted string"
                )
            out.append(byte)
            idx += 1
        raise SyntaxProtocolError("Unterminated quoted string")

    async def _read_literal(self, length: int) -> str:
        if length < 0 or length > self._max_script_size:
            raise LiteralTooLargeError("Literal exceeds maximum allowed size")
        try:
            raw = await self._reader.readexactly(length)
        except asyncio.IncompleteReadError as exc:
            raise SyntaxProtocolError(
                "Unexpected EOF while reading literal"
            ) from exc
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise InvalidUtf8Error("Invalid UTF-8") from exc

    async def _parse_line_tokens(
        self,
        line: bytes,
        allow_atom: bool,
    ) -> list[str]:
        tokens: list[str] = []
        current = line
        while True:
            idx = 0
            length = len(current)
            while idx < length:
                while idx < length and current[idx] == 0x20:
                    idx += 1
                if idx >= length:
                    break

                if current[idx] == 0x22:  # quoted string
                    text, idx = self._parse_quoted(current, idx)
                    tokens.append(text)
                    if idx < length and current[idx] != 0x20:
                        raise SyntaxProtocolError(
                            "Expected space after quoted string"
                        )
                    continue

                if current[idx] == 0x7B:  # '{' literal marker
                    end_brace = current.find(b"}", idx)
                    if end_brace == -1:
                        raise SyntaxProtocolError("Malformed literal header")
                    marker = current[idx : end_brace + 1]
                    match = _LITERAL_RE.match(marker)
                    if not match:
                        raise SyntaxProtocolError("Malformed literal header")
                    trailing = current[end_brace + 1 :]
                    if trailing.strip(b" ") != b"":
                        raise SyntaxProtocolError(
                            "Literal marker must be at end of line"
                        )
                    lit_len = int(match.group(1))
                    lit_text = await self._read_literal(lit_len)
                    tokens.append(lit_text)
                    remainder = await self.read_crlf_line()
                    if remainder is None:
                        raise SyntaxProtocolError(
                            "Unexpected EOF after literal"
                        )
                    if remainder == b"":
                        return tokens
                    if not remainder.startswith(b" "):
                        raise SyntaxProtocolError(
                            "Expected SP or CRLF after literal"
                        )
                    current = remainder
                    idx = 0
                    length = len(current)
                    continue

                # Unquoted atom
                start = idx
                while idx < length and current[idx] != 0x20:
                    if current[idx] in (0x00, 0x22, 0x7B):
                        raise SyntaxProtocolError("Invalid character in atom")
                    idx += 1
                atom_bytes = current[start:idx]
                if not allow_atom and not tokens:
                    raise SyntaxProtocolError("Expected string token")
                try:
                    tokens.append(atom_bytes.decode("ascii", errors="strict"))
                except UnicodeDecodeError as exc:
                    raise SyntaxProtocolError(
                        "Non-ASCII atom is forbidden"
                    ) from exc
            return tokens

    async def read_command(self) -> ParsedCommand | None:
        """Read and parse the next ManageSieve command, or None on EOF."""
        while True:
            line = await self.read_crlf_line()
            if line is None:
                return None
            if line.strip(b" ") == b"":
                continue
            tokens = await self._parse_line_tokens(line, allow_atom=True)
            if not tokens:
                continue
            return ParsedCommand(name=tokens[0].upper(), args=tokens[1:])

    async def read_sasl_line(self) -> str | None:
        """Read a single ManageSieve string line for 2-RTT SASL continuation."""
        line = await self.read_crlf_line()
        if line is None:
            return None
        tokens = await self._parse_line_tokens(line, allow_atom=False)
        if len(tokens) != 1:
            raise SyntaxProtocolError("Expected single SASL string token")
        return tokens[0]
