"""Unit tests for RFC 5804 CommandReader lexer and literal framing."""

from __future__ import annotations

import asyncio

import pytest

from roundcube_managesieve_bridge.protocol.errors import (
    InvalidUtf8Error,
    LineTooLongError,
    LiteralTooLargeError,
    SyntaxProtocolError,
)
from roundcube_managesieve_bridge.protocol.lexer import (
    CommandReader,
    ParsedCommand,
)


def _feed_bytes(data: bytes, max_script_size: int = 1024) -> CommandReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return CommandReader(reader, max_script_size=max_script_size)


async def test_case_insensitive_commands_and_quoted_escapes() -> None:
    cmd_reader = _feed_bytes(
        b'authenticate "PLAIN" "dXNlcg\\""\r\nGetScript "my\\\\script"\r\n'
    )
    first = await cmd_reader.read_command()
    assert first == ParsedCommand("AUTHENTICATE", ["PLAIN", 'dXNlcg"'])
    second = await cmd_reader.read_command()
    assert second == ParsedCommand("GETSCRIPT", ["my\\script"])
    assert await cmd_reader.read_command() is None


async def test_utf8_literal_byte_vs_char_length_and_trailing_crlf() -> None:
    script = "require []; # £ € 中文 🚀\r\n"
    raw = script.encode("utf-8")
    wire = (
        f'PUTSCRIPT "utf8" {{{len(raw)}+}}\r\n'.encode("ascii")
        + raw
        + b"\r\nNOOP\r\n"
    )
    reader = asyncio.StreamReader()
    cmd_reader = CommandReader(reader, max_script_size=1024)

    # Adversarial 1-byte-at-a-time chunking across CRLF and literal boundaries
    async def feed_slowly() -> None:
        for idx in range(len(wire)):
            reader.feed_data(wire[idx : idx + 1])
            await asyncio.sleep(0)
        reader.feed_eof()

    feeder = asyncio.create_task(feed_slowly())
    cmd1 = await cmd_reader.read_command()
    cmd2 = await cmd_reader.read_command()
    await feeder

    assert cmd1 == ParsedCommand("PUTSCRIPT", ["utf8", script])
    assert cmd2 == ParsedCommand("NOOP", [])


async def test_empty_literal_and_multi_literal_command() -> None:
    cmd_reader = _feed_bytes(b"PUTSCRIPT {3+}\r\nabc {0+}\r\n\r\n\r\n")
    cmd = await cmd_reader.read_command()
    assert cmd == ParsedCommand("PUTSCRIPT", ["abc", ""])


async def test_oversized_literal_and_line_too_long() -> None:
    cmd_reader = _feed_bytes(b'PUTSCRIPT "x" {2048+}\r\n', max_script_size=1024)
    with pytest.raises(LiteralTooLargeError) as exc_info:
        await cmd_reader.read_command()
    assert exc_info.value.fatal is True
    assert exc_info.value.code == "QUOTA"

    long_line = b"NOOP " + (b"a" * 9000) + b"\r\n"
    cmd_reader2 = _feed_bytes(long_line)
    with pytest.raises(LineTooLongError):
        await cmd_reader2.read_command()


async def test_invalid_utf8_and_malformed_quotes() -> None:
    cmd_reader = _feed_bytes(b'PUTSCRIPT "x" {2+}\r\n\xff\xfe\r\n')
    with pytest.raises(InvalidUtf8Error):
        await cmd_reader.read_command()

    cmd_reader2 = _feed_bytes(b'GETSCRIPT "unterminated\r\n')
    with pytest.raises(SyntaxProtocolError):
        await cmd_reader2.read_command()


async def test_has_buffered_bytes() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"STARTTLS\r\nNOOP\r\n")
    cmd_reader = CommandReader(reader)
    cmd = await cmd_reader.read_command()
    assert cmd == ParsedCommand("STARTTLS", [])
    assert cmd_reader.has_buffered_bytes() is True


@pytest.mark.parametrize(
    "bad_wire",
    [
        b'GETSCRIPT "bad\\xescape"\r\n',
        b'GETSCRIPT "null\x00byte"\r\n',
        b'GETSCRIPT "nospace"EXTRA\r\n',
        b"PUTSCRIPT {abc+}\r\n",
        b"PUTSCRIPT {3+}trailing\r\n",
        b"PUTSCRIPT {3+}\r\nabcEXTRA\r\n",
        b"PUTSCRIPT {5+}\r\nabc",
        b"NOOP \xff\r\n",
    ],
)
async def test_malformed_wire_inputs(bad_wire: bytes) -> None:
    cmd_reader = _feed_bytes(bad_wire)
    with pytest.raises(SyntaxProtocolError):
        await cmd_reader.read_command()


async def test_read_sasl_line_and_lenient_lf() -> None:
    cmd_reader = _feed_bytes(b"NOOP\n")
    assert await cmd_reader.read_command() == ParsedCommand("NOOP", [])

    sasl_reader = _feed_bytes(b'"*"\r\n')
    assert await sasl_reader.read_sasl_line() == "*"

    bad_sasl = _feed_bytes(b'"a" "b"\r\n')
    with pytest.raises(SyntaxProtocolError):
        await bad_sasl.read_sasl_line()
