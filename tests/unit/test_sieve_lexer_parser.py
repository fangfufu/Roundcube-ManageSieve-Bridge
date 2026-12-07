"""Unit tests for the RFC 5228 Sieve lexer and recursive-descent parser."""

from __future__ import annotations

import pytest

from roundcube_managesieve_bridge.sieve.ast import (
    NumberLiteral,
    StringList,
    StringLiteral,
    TagArgument,
)
from roundcube_managesieve_bridge.sieve.errors import SieveParseError
from roundcube_managesieve_bridge.sieve.lexer import TokenKind, tokenise
from roundcube_managesieve_bridge.sieve.parser import parse_script


def test_lexer_strings_numbers_tags_and_comments() -> None:
    src = (
        "# leading comment\n"
        "/* block\ncomment */\n"
        'require ["fileinto", "reject"];\n'
        "if size :over 10K {\n"
        "  reject text: # inline comment\r\n"
        "Line one\r\n"
        "..dot line\r\n"
        ".\r\n"
        ";\n"
        "}\n"
    )
    tokens = tokenise(src)
    kinds = [t.kind for t in tokens]
    assert TokenKind.IDENT in kinds
    assert TokenKind.LBRACKET in kinds
    assert TokenKind.TAG in kinds
    assert TokenKind.NUMBER in kinds
    num_tok = next(t for t in tokens if t.kind == TokenKind.NUMBER)
    assert num_tok.int_value == 10240
    assert num_tok.value == "10K"
    ml_tok = next(
        t for t in tokens if t.kind == TokenKind.STRING and t.is_multiline
    )
    assert ml_tok.value == "Line one\n.dot line"


def test_lexer_quoted_escapes_and_error_lines() -> None:
    src = 'header :is "Subject" "a\\"b\\\\c";'
    tokens = tokenise(src)
    strings = [t.value for t in tokens if t.kind == TokenKind.STRING]
    assert strings == ["Subject", 'a"b\\c']

    with pytest.raises(SieveParseError, match="line 2"):
        tokenise('require ["fileinto"];\n"unterminated')

    with pytest.raises(SieveParseError, match="line 1"):
        tokenise("/* unterminated")

    with pytest.raises(SieveParseError, match="line 1"):
        tokenise("text:\nhello\n")

    with pytest.raises(SieveParseError, match="line 1"):
        tokenise("10X")


def test_parser_control_flow_and_roundcube_metadata() -> None:
    src = (
        "# rule:[Filter One]\n"
        'if allof (header :contains "Subject" "hi", not size :under 5M) {\n'
        '  fileinto "Work";\n'
        "}\n"
        'elsif exists "X-Spam" {\n'
        "  discard;\n"
        "}\n"
        "else {\n"
        "  keep;\n"
        "}\n"
        "# rule:[Disabled Rule]\n"
        'if false # header :is "From" "a@b.com"\n'
        "{\n"
        "  stop;\n"
        "}\n"
    )
    script = parse_script(src)
    assert len(script.commands) == 4
    c0, c1, c2, c3 = script.commands
    assert c0.name == "if"
    assert c0.rule_name == "Filter One"
    assert c0.test is not None
    assert c0.test.name == "allof"
    assert len(c0.test.subtests) == 2
    assert c1.name == "elsif"
    assert c2.name == "else"
    assert c3.name == "if"
    assert c3.rule_name == "Disabled Rule"
    assert c3.is_roundcube_disabled is True
    assert c3.test is not None
    assert c3.test.name == "header"


def test_parser_arguments_and_grammar_errors() -> None:
    script = parse_script(
        'require ["fileinto", "copy"];\n'
        'if header :comparator "i;octet" :is ["From", "Sender"] "x" {\n'
        '  fileinto :copy "Archive";\n'
        "}\n"
    )
    req = script.commands[0]
    assert isinstance(req.arguments[0], StringList)
    if_cmd = script.commands[1]
    assert if_cmd.test is not None
    assert isinstance(if_cmd.test.arguments[0], TagArgument)
    assert isinstance(if_cmd.test.arguments[1], StringLiteral)
    assert isinstance(if_cmd.test.arguments[2], TagArgument)
    assert isinstance(if_cmd.test.arguments[3], StringList)

    # Number literal
    s2 = parse_script("if size :over 2G { discard; }")
    assert s2.commands[0].test is not None
    assert isinstance(s2.commands[0].test.arguments[1], NumberLiteral)
    assert s2.commands[0].test.arguments[1].value == 2 * 1024 * 1024 * 1024

    with pytest.raises(SieveParseError, match="without preceding"):
        parse_script("else { keep; }")

    with pytest.raises(SieveParseError, match="cannot follow 'else'"):
        parse_script("if true { keep; } else { discard; } else { keep; }")

    with pytest.raises(SieveParseError, match="Expected '\\}'"):
        parse_script("if true { keep;")
