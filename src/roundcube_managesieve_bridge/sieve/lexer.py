"""RFC 5228 Sieve lexical analyser."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from roundcube_managesieve_bridge.sieve.errors import SieveParseError

_QUANTIFIERS: dict[str, int] = {
    "K": 1024,
    "M": 1024 * 1024,
    "G": 1024 * 1024 * 1024,
}


class TokenKind(Enum):
    """Lexical token categories for RFC 5228 Sieve."""

    IDENT = "IDENT"
    TAG = "TAG"
    NUMBER = "NUMBER"
    STRING = "STRING"
    LBRACKET = "LBRACKET"
    RBRACKET = "RBRACKET"
    LPAREN = "LPAREN"
    RPAREN = "RPAREN"
    LBRACE = "LBRACE"
    RBRACE = "RBRACE"
    COMMA = "COMMA"
    SEMICOLON = "SEMICOLON"
    RULE_COMMENT = "RULE_COMMENT"
    DISABLED_COMMENT = "DISABLED_COMMENT"
    COMMENT = "COMMENT"
    EOF = "EOF"


@dataclass(frozen=True, slots=True)
class Token:
    """Single lexical token with 1-based line and column."""

    kind: TokenKind
    value: str
    line: int
    column: int
    int_value: int | None = None
    is_multiline: bool = False


_PUNCT: dict[str, TokenKind] = {
    "[": TokenKind.LBRACKET,
    "]": TokenKind.RBRACKET,
    "(": TokenKind.LPAREN,
    ")": TokenKind.RPAREN,
    "{": TokenKind.LBRACE,
    "}": TokenKind.RBRACE,
    ",": TokenKind.COMMA,
    ";": TokenKind.SEMICOLON,
}


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_"


def _is_ident_cont(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def tokenise(text: str, *, include_comments: bool = False) -> list[Token]:
    """Tokenise RFC 5228 Sieve source *text*."""
    tokens: list[Token] = []
    pos = 0
    length = len(text)
    line = 1
    col = 1

    def advance(count: int = 1) -> None:
        nonlocal pos, line, col
        for _ in range(count):
            ch = text[pos]
            pos += 1
            if ch == "\n":
                line += 1
                col = 1
            else:
                col += 1

    while pos < length:
        ch = text[pos]

        # Whitespace
        if ch in " \t\r\n":
            advance()
            continue

        # Hash comment
        if ch == "#":
            start_line, start_col = line, col
            advance()
            start = pos
            while pos < length and text[pos] not in "\r\n":
                advance()
            raw_comment = text[start:pos]
            if raw_comment.startswith(" rule:[") and raw_comment.endswith("]"):
                tokens.append(
                    Token(
                        kind=TokenKind.RULE_COMMENT,
                        value=raw_comment[7:-1],
                        line=start_line,
                        column=start_col,
                    )
                )
            elif include_comments:
                tokens.append(
                    Token(
                        kind=TokenKind.COMMENT,
                        value=raw_comment,
                        line=start_line,
                        column=start_col,
                    )
                )
            elif (
                len(tokens) >= 2
                and tokens[-2].kind == TokenKind.IDENT
                and tokens[-2].value.lower() == "if"
                and tokens[-1].kind == TokenKind.IDENT
                and tokens[-1].value.lower() == "false"
                and tokens[-1].line == start_line
            ):
                tokens.append(
                    Token(
                        kind=TokenKind.DISABLED_COMMENT,
                        value=raw_comment,
                        line=start_line,
                        column=start_col,
                    )
                )
            continue

        # Bracket comment /* ... */
        if ch == "/" and pos + 1 < length and text[pos + 1] == "*":
            start_line, start_col = line, col
            advance(2)
            start = pos
            closed = False
            while pos < length:
                if (
                    text[pos] == "*"
                    and pos + 1 < length
                    and text[pos + 1] == "/"
                ):
                    raw_comment = text[start:pos]
                    advance(2)
                    closed = True
                    if include_comments:
                        tokens.append(
                            Token(
                                kind=TokenKind.COMMENT,
                                value=raw_comment,
                                line=start_line,
                                column=start_col,
                            )
                        )
                    break
                advance()
            if not closed:
                raise SieveParseError(
                    start_line, "Unterminated /* ... */ comment"
                )
            continue

        # Punctuation
        if ch in _PUNCT:
            tokens.append(
                Token(
                    kind=_PUNCT[ch],
                    value=ch,
                    line=line,
                    column=col,
                )
            )
            advance()
            continue

        # Quoted string
        if ch == '"':
            start_line, start_col = line, col
            advance()
            chars: list[str] = []
            closed = False
            while pos < length:
                c = text[pos]
                if c == '"':
                    advance()
                    closed = True
                    break
                if c == "\\":
                    advance()
                    if pos >= length:
                        raise SieveParseError(
                            start_line, "Unterminated quoted string"
                        )
                    chars.append(text[pos])
                    advance()
                    continue
                chars.append(c)
                advance()
            if not closed:
                raise SieveParseError(start_line, "Unterminated quoted string")
            tokens.append(
                Token(
                    kind=TokenKind.STRING,
                    value="".join(chars),
                    line=start_line,
                    column=start_col,
                    is_multiline=False,
                )
            )
            continue

        # Tag :identifier
        if ch == ":":
            start_line, start_col = line, col
            advance()
            if pos >= length or not _is_ident_start(text[pos]):
                raise SieveParseError(
                    start_line, "Expected identifier after ':'"
                )
            start = pos
            while pos < length and _is_ident_cont(text[pos]):
                advance()
            tokens.append(
                Token(
                    kind=TokenKind.TAG,
                    value=text[start:pos].lower(),
                    line=start_line,
                    column=start_col,
                )
            )
            continue

        # Number with optional K/M/G quantifier
        if ch.isdigit():
            start_line, start_col = line, col
            start = pos
            while pos < length and text[pos].isdigit():
                advance()
            digits = text[start:pos]
            mult = 1
            raw = digits
            if pos < length and text[pos].upper() in _QUANTIFIERS:
                q = text[pos].upper()
                mult = _QUANTIFIERS[q]
                raw += text[pos]
                advance()
            if pos < length and _is_ident_cont(text[pos]):
                raise SieveParseError(
                    start_line, f"Invalid number literal {raw!r}"
                )
            tokens.append(
                Token(
                    kind=TokenKind.NUMBER,
                    value=raw,
                    line=start_line,
                    column=start_col,
                    int_value=int(digits) * mult,
                )
            )
            continue

        # Identifier or text: multi-line string
        if _is_ident_start(ch):
            start_line, start_col = line, col
            start = pos
            while pos < length and _is_ident_cont(text[pos]):
                advance()
            ident = text[start:pos]
            if ident.lower() == "text" and pos < length and text[pos] == ":":
                advance()
                body = _read_multiline_string(
                    text,
                    start_line,
                    lambda: pos,
                    lambda n: advance(n),
                )
                tokens.append(
                    Token(
                        kind=TokenKind.STRING,
                        value=body,
                        line=start_line,
                        column=start_col,
                        is_multiline=True,
                    )
                )
                continue
            tokens.append(
                Token(
                    kind=TokenKind.IDENT,
                    value=ident,
                    line=start_line,
                    column=start_col,
                )
            )
            continue

        raise SieveParseError(line, f"Unexpected character {ch!r}")

    tokens.append(Token(kind=TokenKind.EOF, value="", line=line, column=col))
    return tokens


def _read_multiline_string(
    text: str,
    start_line: int,
    get_pos: Callable[[], int],
    advance: Callable[[int], None],
) -> str:
    length = len(text)
    pos = get_pos()

    while pos < length and text[pos] in " \t":
        advance(1)
        pos = get_pos()

    if pos < length and text[pos] == "#":
        while pos < length and text[pos] not in "\r\n":
            advance(1)
            pos = get_pos()

    if pos < length and text[pos] == "\r":
        advance(1)
        pos = get_pos()
    if pos < length and text[pos] == "\n":
        advance(1)
    else:
        raise SieveParseError(start_line, "Expected newline after 'text:'")

    lines: list[str] = []
    while True:
        pos = get_pos()
        if pos >= length:
            raise SieveParseError(
                start_line, "Unterminated multi-line text: string"
            )
        line_start = pos
        while pos < length and text[pos] not in "\r\n":
            advance(1)
            pos = get_pos()
        raw_line = text[line_start:pos]

        has_crlf = False
        if pos < length and text[pos] == "\r":
            advance(1)
            pos = get_pos()
            has_crlf = True
        if pos < length and text[pos] == "\n":
            advance(1)
            has_crlf = True
        elif has_crlf:
            # Bare CR without LF is treated as line end
            pass

        if raw_line == ".":
            break

        if raw_line.startswith(".."):
            raw_line = raw_line[1:]
        lines.append(raw_line)

    return "\n".join(lines)
