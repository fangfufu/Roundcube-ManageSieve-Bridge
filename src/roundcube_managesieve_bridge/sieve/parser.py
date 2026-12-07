"""Recursive-descent RFC 5228 Sieve parser."""

from __future__ import annotations

from roundcube_managesieve_bridge.sieve.ast import (
    ArgumentNode,
    CommandNode,
    NumberLiteral,
    ScriptNode,
    StringList,
    StringLiteral,
    TagArgument,
    TestNode,
)
from roundcube_managesieve_bridge.sieve.errors import SieveParseError
from roundcube_managesieve_bridge.sieve.lexer import Token, TokenKind, tokenise


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> Token:
        return self._tokens[self._pos]

    def _advance(self) -> Token:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def _expect(self, kind: TokenKind, desc: str) -> Token:
        tok = self._peek()
        if tok.kind != kind:
            raise SieveParseError(
                tok.line, f"Expected {desc}, got {tok.value!r}"
            )
        self._pos += 1
        return tok

    def parse_script(self) -> ScriptNode:
        commands = self._parse_commands(stop_at_rbrace=False)
        return ScriptNode(commands=tuple(commands))

    def _parse_commands(self, *, stop_at_rbrace: bool) -> list[CommandNode]:
        commands: list[CommandNode] = []
        pending_rule_name: str | None = None

        while True:
            tok = self._peek()
            if tok.kind == TokenKind.EOF:
                if stop_at_rbrace:
                    raise SieveParseError(tok.line, "Expected '}' before EOF")
                break
            if tok.kind == TokenKind.RBRACE:
                if not stop_at_rbrace:
                    raise SieveParseError(tok.line, "Unexpected '}'")
                break
            if tok.kind == TokenKind.RULE_COMMENT:
                pending_rule_name = tok.value
                self._advance()
                continue
            if tok.kind == TokenKind.DISABLED_COMMENT:
                self._advance()
                continue

            cmd = self._parse_command(rule_name=pending_rule_name)
            pending_rule_name = None

            if cmd.name in ("elsif", "else"):
                if commands and commands[-1].name == "else":
                    raise SieveParseError(
                        cmd.line,
                        f"'{cmd.name}' cannot follow 'else'",
                    )
                if not commands or commands[-1].name not in ("if", "elsif"):
                    raise SieveParseError(
                        cmd.line,
                        f"'{cmd.name}' without preceding 'if' or 'elsif'",
                    )

            commands.append(cmd)

        return commands

    def _parse_command(self, rule_name: str | None) -> CommandNode:
        ident = self._expect(TokenKind.IDENT, "command identifier")
        name = ident.value.lower()

        if name in ("if", "elsif"):
            return self._parse_conditional(name, ident.line, rule_name)

        if name == "else":
            if self._peek().kind != TokenKind.LBRACE:
                raise SieveParseError(
                    self._peek().line, "Expected '{' after 'else'"
                )
            block = self._parse_block()
            return CommandNode(
                name="else",
                arguments=(),
                test=None,
                block=block,
                line=ident.line,
                rule_name=rule_name,
            )

        args = self._parse_arguments()
        if self._peek().kind == TokenKind.LBRACE:
            block = self._parse_block()
            return CommandNode(
                name=name,
                arguments=tuple(args),
                test=None,
                block=block,
                line=ident.line,
                rule_name=rule_name,
            )
        self._expect(TokenKind.SEMICOLON, "';'")
        return CommandNode(
            name=name,
            arguments=tuple(args),
            test=None,
            block=None,
            line=ident.line,
            rule_name=rule_name,
        )

    def _parse_conditional(
        self,
        name: str,
        line: int,
        rule_name: str | None,
    ) -> CommandNode:
        is_disabled = False
        test = self._parse_test()

        if (
            name == "if"
            and test.name == "false"
            and self._peek().kind == TokenKind.DISABLED_COMMENT
        ):
            disabled_tok = self._advance()
            parsed_disabled = _try_parse_disabled_test(disabled_tok.value)
            if parsed_disabled is not None:
                test = parsed_disabled
                is_disabled = True

        while self._peek().kind == TokenKind.DISABLED_COMMENT:
            self._advance()

        block = self._parse_block()
        return CommandNode(
            name=name,
            arguments=(),
            test=test,
            block=block,
            line=line,
            rule_name=rule_name,
            is_roundcube_disabled=is_disabled,
        )

    def _parse_block(self) -> tuple[CommandNode, ...]:
        self._expect(TokenKind.LBRACE, "'{'")
        cmds = self._parse_commands(stop_at_rbrace=True)
        self._expect(TokenKind.RBRACE, "'}'")
        return tuple(cmds)

    def _parse_arguments(self) -> list[ArgumentNode]:
        args: list[ArgumentNode] = []
        while True:
            tok = self._peek()
            if tok.kind == TokenKind.TAG:
                self._advance()
                args.append(TagArgument(name=tok.value, line=tok.line))
            elif tok.kind == TokenKind.NUMBER:
                self._advance()
                if tok.int_value is None:
                    raise SieveParseError(tok.line, "Invalid number literal")
                args.append(
                    NumberLiteral(
                        value=tok.int_value,
                        raw=tok.value,
                        line=tok.line,
                    )
                )
            elif tok.kind == TokenKind.STRING:
                self._advance()
                args.append(
                    StringLiteral(
                        value=tok.value,
                        line=tok.line,
                        is_multiline=tok.is_multiline,
                    )
                )
            elif tok.kind == TokenKind.LBRACKET:
                args.append(self._parse_string_list())
            else:
                break
        return args

    def _parse_string_list(self) -> StringList:
        lbrack = self._expect(TokenKind.LBRACKET, "'['")
        items: list[StringLiteral] = []
        first = self._expect(TokenKind.STRING, "string literal")
        items.append(
            StringLiteral(
                value=first.value,
                line=first.line,
                is_multiline=first.is_multiline,
            )
        )
        while self._peek().kind == TokenKind.COMMA:
            self._advance()
            item = self._expect(TokenKind.STRING, "string literal")
            items.append(
                StringLiteral(
                    value=item.value,
                    line=item.line,
                    is_multiline=item.is_multiline,
                )
            )
        self._expect(TokenKind.RBRACKET, "']'")
        return StringList(items=tuple(items), line=lbrack.line)

    def _parse_test(self) -> TestNode:
        ident = self._expect(TokenKind.IDENT, "test identifier")
        name = ident.value.lower()

        if name == "not":
            sub = self._parse_test()
            return TestNode(
                name="not",
                arguments=(),
                subtests=(sub,),
                line=ident.line,
            )

        if name in ("allof", "anyof"):
            subtests = self._parse_test_list()
            return TestNode(
                name=name,
                arguments=(),
                subtests=subtests,
                line=ident.line,
            )

        args = self._parse_arguments()
        return TestNode(
            name=name,
            arguments=tuple(args),
            subtests=(),
            line=ident.line,
        )

    def _parse_test_list(self) -> tuple[TestNode, ...]:
        self._expect(TokenKind.LPAREN, "'('")
        tests: list[TestNode] = [self._parse_test()]
        while self._peek().kind == TokenKind.COMMA:
            self._advance()
            tests.append(self._parse_test())
        self._expect(TokenKind.RPAREN, "')'")
        return tuple(tests)


def _try_parse_disabled_test(fragment: str) -> TestNode | None:
    try:
        tokens = tokenise(fragment)
    except SieveParseError:
        return None
    parser = _Parser(tokens)
    try:
        test = parser._parse_test()
        if parser._peek().kind != TokenKind.EOF:
            return None
    except SieveParseError:
        return None
    return test


def parse_script(text: str) -> ScriptNode:
    """Parse RFC 5228 Sieve source *text* into a ``ScriptNode`` AST."""
    tokens = tokenise(text)
    parser = _Parser(tokens)
    return parser.parse_script()
