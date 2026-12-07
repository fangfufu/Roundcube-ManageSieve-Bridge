"""Strict Roundcube validation and control-flow lowering for Sieve ASTs."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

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
from roundcube_managesieve_bridge.sieve.errors import SieveUnsupportedError
from roundcube_managesieve_bridge.sieve.ir import (
    AddheaderAction,
    AddressTest,
    BodyTest,
    DateTest,
    DeleteheaderAction,
    DuplicateTest,
    ExistsTest,
    FileintoAction,
    FlagAction,
    HeaderTest,
    NotifyAction,
    RedirectAction,
    RejectAction,
    RoundcubeRule,
    RuleAction,
    RuleTest,
    SetAction,
    SimpleAction,
    SizeTest,
    SpamtestTest,
    StringTest,
    VacationAction,
)

ROUNDCUBE_FORM_EXTENSIONS: frozenset[str] = frozenset(
    {
        "fileinto",
        "copy",
        "reject",
        "ereject",
        "vacation",
        "vacation-seconds",
        "imap4flags",
        "imapflags",
        "editheader",
        "variables",
        "enotify",
        "notify",
        "body",
        "date",
        "duplicate",
        "spamtest",
        "relational",
        "regex",
        "envelope",
        "subaddress",
        "index",
        "mime",
        "comparator-i;ascii-numeric",
        "comparator-i;octet",
        "comparator-i;ascii-casemap",
    }
)

_ADDR_HEADERS: frozenset[str] = frozenset(
    {
        "from",
        "to",
        "cc",
        "bcc",
        "sender",
        "resent-from",
        "resent-to",
        "reply-to",
        "resent-reply-to",
        "resent-sender",
        "resent-cc",
        "resent-bcc",
        "for-approval",
        "for-handling",
        "for-comment",
        "apparently-to",
        "errors-to",
        "delivered-to",
        "return-receipt-to",
        "x-admin",
        "read-receipt-to",
        "x-confirm-reading-to",
        "return-receipt-requested",
        "registered-mail-reply-requested-by",
        "mail-followup-to",
        "mail-reply-to",
        "abuse-reports-to",
        "x-complaints-to",
        "x-report-abuse-to",
        "x-beenthere",
    }
)

_DATE_PART_PATTERNS: dict[str, re.Pattern[str]] = {
    "date": re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"),
    "iso8601": re.compile(r"^[0-9: .,ZWT+-]+$"),
    "std11": re.compile(
        r"^((Sun|Mon|Tue|Wed|Thu|Fri|Sat),\s+)?[0-9]{1,2}\s+"
        r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+[0-9]{2,4}\s+"
        r"[0-9]{2}:[0-9]{2}(:[0-9]{2})?\s+([+-]*[0-9]{4}|[A-Z]{1,3})$"
    ),
    "julian": re.compile(r"^[0-9]+$"),
    "time": re.compile(r"^[0-9]{2}:[0-9]{2}:[0-9]{2}$"),
    "year": re.compile(r"^[0-9]{4}$"),
    "month": re.compile(r"^(0[1-9]|1[0-2])$"),
    "day": re.compile(r"^(0[1-9]|[12][0-9]|3[01])$"),
    "hour": re.compile(r"^([01][0-9]|2[0-3])$"),
    "minute": re.compile(r"^[0-5][0-9]$"),
    "second": re.compile(r"^([0-5][0-9]|60)$"),
    "weekday": re.compile(r"^[0-6]$"),
    "zone": re.compile(r"^[+-][0-9]{4}$"),
}

_HEADER_NAME_RE = re.compile(r"^[\x21-\x39\x41-\x7E]+$")
_EDITHEADER_NAME_RE = re.compile(r"^[0-9a-zA-Z_-]+$")
_VAR_NAME_RE = re.compile(r"^[0-9a-zA-Z_]+$")
_EMAIL_RE = re.compile(r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$")
_HTML_TAG_RE = re.compile(r"<[^>]*>")
_ENCODED_CHAR_RE = re.compile(r"\$\{(?:hex|unicode):[^}]+\}", re.IGNORECASE)
_MATCH_VAR_RE = re.compile(r"\$\{[0-9]+\}")

_RELATIONAL_OPS = frozenset({"gt", "ge", "lt", "le", "eq", "ne"})
_INVERT_RELATIONAL = {
    "gt": "le",
    "ge": "lt",
    "lt": "ge",
    "le": "gt",
    "eq": "ne",
    "ne": "eq",
}
_VALID_COMPARATORS = frozenset(
    {"i;octet", "i;ascii-casemap", "i;ascii-numeric"}
)


@dataclass(frozen=True, slots=True)
class LoweringContext:
    """Server and form capabilities used during Sieve validation/lowering."""

    supported_extensions: frozenset[str] = ROUNDCUBE_FORM_EXTENSIONS
    disabled_actions: frozenset[str] = frozenset()
    redirect_domains: tuple[str, ...] = ()
    notify_methods: tuple[str, ...] = ("mailto",)


@dataclass(frozen=True, slots=True)
class _BoolTrue:
    pass


@dataclass(frozen=True, slots=True)
class _BoolFalse:
    pass


@dataclass(frozen=True, slots=True)
class _BoolLeaf:
    test: RuleTest


@dataclass(frozen=True, slots=True)
class _BoolAnd:
    items: tuple[_BoolExpr, ...]


@dataclass(frozen=True, slots=True)
class _BoolOr:
    items: tuple[_BoolExpr, ...]


_BoolExpr = _BoolTrue | _BoolFalse | _BoolLeaf | _BoolAnd | _BoolOr


def _check_no_encoded_char(value: str, line: int) -> None:
    if _ENCODED_CHAR_RE.search(value):
        raise SieveUnsupportedError(
            line,
            "encoded-character (${hex:...}/${unicode:...}) is not supported "
            "by Roundcube filter rules",
        )


def _check_trimmed_non_empty(value: str, line: int, label: str) -> None:
    if value == "":
        raise SieveUnsupportedError(
            line, f"Empty {label} is rejected by Roundcube filter forms"
        )
    if value != value.strip():
        raise SieveUnsupportedError(
            line,
            f"Leading or trailing whitespace in {label} is trimmed by "
            "Roundcube filter forms",
        )


def _check_no_html_tags(value: str, line: int, label: str) -> None:
    if _HTML_TAG_RE.search(value):
        raise SieveUnsupportedError(
            line,
            f"HTML-like '<...>' sequence in {label} would be stripped by "
            "Roundcube",
        )


def _strings_from_arg(arg: ArgumentNode, line: int) -> tuple[str, ...]:
    if isinstance(arg, StringLiteral):
        _check_no_encoded_char(arg.value, arg.line)
        return (arg.value,)
    if isinstance(arg, StringList):
        for item in arg.items:
            _check_no_encoded_char(item.value, item.line)
        return tuple(item.value for item in arg.items)
    raise SieveUnsupportedError(line, "Expected string or string list")


def _single_string(arg: ArgumentNode, line: int) -> str:
    if isinstance(arg, StringLiteral):
        _check_no_encoded_char(arg.value, arg.line)
        return arg.value
    raise SieveUnsupportedError(line, "Expected single string literal")


def _invert_size_test(test: SizeTest, line: int) -> _BoolExpr:
    mult = {"": 1, "K": 1024, "M": 1024 * 1024, "G": 1024 * 1024 * 1024}[
        test.unit
    ]
    total_bytes = test.size_value * mult
    if test.direction == "over":
        return _BoolLeaf(
            SizeTest(direction="under", size_value=total_bytes + 1, unit="")
        )
    if total_bytes == 0:
        return _BoolTrue()
    return _BoolLeaf(
        SizeTest(direction="over", size_value=total_bytes - 1, unit="")
    )


def _negate_leaf(test: RuleTest, line: int) -> _BoolExpr:
    if isinstance(test, SizeTest):
        return _invert_size_test(test, line)
    if isinstance(test, SpamtestTest):
        if not test.op.startswith("value-"):
            raise SieveUnsupportedError(
                line, "Cannot negate 'spamtest' without relational operator"
            )
        rel = test.op[6:]
        inv = _INVERT_RELATIONAL.get(rel)
        if inv is None:
            raise SieveUnsupportedError(
                line, f"Cannot negate spamtest operator {test.op!r}"
            )
        return _BoolLeaf(SpamtestTest(op=f"value-{inv}", target=test.target))
    if isinstance(test, HeaderTest):
        return _BoolLeaf(
            HeaderTest(
                headers=test.headers,
                patterns=test.patterns,
                match_type=test.match_type,
                comparator=test.comparator,
                not_flag=not test.not_flag,
                index=test.index,
                index_last=test.index_last,
                mime_part=test.mime_part,
                mime_type=test.mime_type,
                mime_param=test.mime_param,
            )
        )
    if isinstance(test, AddressTest):
        return _BoolLeaf(
            AddressTest(
                kind=test.kind,
                headers=test.headers,
                patterns=test.patterns,
                address_part=test.address_part,
                match_type=test.match_type,
                comparator=test.comparator,
                not_flag=not test.not_flag,
                index=test.index,
                index_last=test.index_last,
                mime_part=test.mime_part,
                mime_type=test.mime_type,
                mime_param=test.mime_param,
            )
        )
    if isinstance(test, ExistsTest):
        return _BoolLeaf(
            ExistsTest(
                headers=test.headers,
                not_flag=not test.not_flag,
                mime_part=test.mime_part,
                mime_type=test.mime_type,
                mime_param=test.mime_param,
            )
        )
    if isinstance(test, BodyTest):
        return _BoolLeaf(
            BodyTest(
                patterns=test.patterns,
                transform=test.transform,
                content_types=test.content_types,
                match_type=test.match_type,
                comparator=test.comparator,
                not_flag=not test.not_flag,
            )
        )
    if isinstance(test, DateTest):
        return _BoolLeaf(
            DateTest(
                is_currentdate=test.is_currentdate,
                header=test.header,
                part=test.part,
                patterns=test.patterns,
                match_type=test.match_type,
                comparator=test.comparator,
                not_flag=not test.not_flag,
                index=test.index,
                index_last=test.index_last,
            )
        )
    if isinstance(test, StringTest):
        return _BoolLeaf(
            StringTest(
                sources=test.sources,
                patterns=test.patterns,
                match_type=test.match_type,
                comparator=test.comparator,
                not_flag=not test.not_flag,
            )
        )
    if isinstance(test, DuplicateTest):
        return _BoolLeaf(
            DuplicateTest(
                not_flag=not test.not_flag,
                handle=test.handle,
                header=test.header,
                uniqueid=test.uniqueid,
                seconds=test.seconds,
                last=test.last,
            )
        )
    raise SieveUnsupportedError(line, "Unsupported test negation")


def _negate_bool(expr: _BoolExpr, line: int) -> _BoolExpr:
    if isinstance(expr, _BoolTrue):
        return _BoolFalse()
    if isinstance(expr, _BoolFalse):
        return _BoolTrue()
    if isinstance(expr, _BoolLeaf):
        return _negate_leaf(expr.test, line)
    if isinstance(expr, _BoolAnd):
        return _flatten_or(
            tuple(_negate_bool(item, line) for item in expr.items)
        )
    return _flatten_and(tuple(_negate_bool(item, line) for item in expr.items))


def _flatten_and(items: tuple[_BoolExpr, ...]) -> _BoolExpr:
    flat: list[_BoolExpr] = []
    for item in items:
        if isinstance(item, _BoolFalse):
            return _BoolFalse()
        if isinstance(item, _BoolTrue):
            continue
        if isinstance(item, _BoolAnd):
            flat.extend(item.items)
        else:
            flat.append(item)
    if not flat:
        return _BoolTrue()
    if len(flat) == 1:
        return flat[0]
    return _BoolAnd(tuple(flat))


def _flatten_or(items: tuple[_BoolExpr, ...]) -> _BoolExpr:
    flat: list[_BoolExpr] = []
    for item in items:
        if isinstance(item, _BoolTrue):
            return _BoolTrue()
        if isinstance(item, _BoolFalse):
            continue
        if isinstance(item, _BoolOr):
            flat.extend(item.items)
        else:
            flat.append(item)
    if not flat:
        return _BoolFalse()
    if len(flat) == 1:
        return flat[0]
    return _BoolOr(tuple(flat))


def _expr_uses_match_vars_capture(expr: _BoolExpr) -> bool:
    if isinstance(expr, _BoolLeaf):
        t = expr.test
        if isinstance(
            t, (HeaderTest, AddressTest, BodyTest, DateTest, StringTest)
        ):
            return t.match_type in ("matches", "regex")
        return False
    if isinstance(expr, (_BoolAnd, _BoolOr)):
        return any(_expr_uses_match_vars_capture(i) for i in expr.items)
    return False


def _action_reads_match_vars(action: RuleAction) -> bool:
    texts: list[str] = []
    if isinstance(action, FileintoAction):
        texts.append(action.mailbox)
    elif isinstance(action, RedirectAction):
        texts.append(action.address)
    elif isinstance(action, RejectAction):
        texts.append(action.reason)
    elif isinstance(action, AddheaderAction):
        texts.extend([action.name, action.value])
    elif isinstance(action, DeleteheaderAction):
        texts.append(action.name)
        texts.extend(action.patterns)
    elif isinstance(action, VacationAction):
        texts.extend([action.reason, action.subject, action.from_addr])
        texts.extend(action.addresses)
    elif isinstance(action, SetAction):
        texts.extend([action.name, action.value])
    elif isinstance(action, NotifyAction):
        texts.extend([action.target, action.message, action.from_addr])
        texts.extend(action.options)
    elif isinstance(action, FlagAction):
        texts.extend(action.flags)
    return any(_MATCH_VAR_RE.search(s) for s in texts)


def _var_is_yes(var_name: str) -> _BoolLeaf:
    return _BoolLeaf(
        StringTest(
            sources=(f"${{{var_name}}}",),
            patterns=("yes",),
            match_type="is",
        )
    )


def _var_is_not_yes(var_name: str) -> _BoolLeaf:
    return _BoolLeaf(
        StringTest(
            sources=(f"${{{var_name}}}",),
            patterns=("yes",),
            match_type="is",
            not_flag=True,
        )
    )


def _make_set_yes(var_name: str) -> SetAction:
    return SetAction(name=var_name, value="yes")


@dataclass(slots=True)
class _Lowerer:
    ctx: LoweringContext
    declared_exts: set[str] = field(default_factory=set)
    _var_counter: int = 0
    _rule_counter: int = 0
    _used_names: set[str] = field(default_factory=set)

    def _alloc_var(self, prefix: str) -> str:
        self._var_counter += 1
        return f"rcb_{prefix}{self._var_counter}"

    def _alloc_rule_name(self, preferred: str | None) -> str:
        if preferred:
            candidate = preferred.strip()
            if candidate and candidate not in self._used_names:
                self._used_names.add(candidate)
                return candidate
            if candidate:
                suffix = 2
                while f"{candidate} ({suffix})" in self._used_names:
                    suffix += 1
                unique = f"{candidate} ({suffix})"
                self._used_names.add(unique)
                return unique
        self._rule_counter += 1
        candidate = f"rule-{self._rule_counter}"
        while candidate in self._used_names:
            self._rule_counter += 1
            candidate = f"rule-{self._rule_counter}"
        self._used_names.add(candidate)
        return candidate

    def _require_ext(self, ext: str, line: int) -> None:
        if ext not in self.ctx.supported_extensions:
            raise SieveUnsupportedError(
                line, f"Extension {ext!r} is not supported by Roundcube server"
            )
        if ext not in self.declared_exts:
            raise SieveUnsupportedError(
                line, f"Extension {ext!r} used without 'require'"
            )

    def _require_any_ext(self, exts: tuple[str, ...], line: int) -> str:
        for ext in exts:
            if (
                ext in self.declared_exts
                and ext in self.ctx.supported_extensions
            ):
                return ext
        for ext in exts:
            if ext in self.ctx.supported_extensions:
                raise SieveUnsupportedError(
                    line,
                    f"Extension {exts[0]!r} used without 'require'",
                )
        raise SieveUnsupportedError(
            line,
            f"None of {exts!r} supported by Roundcube server",
        )

    def _require_variables_for_lowering(self, line: int, reason: str) -> None:
        if "variables" not in self.ctx.supported_extensions:
            raise SieveUnsupportedError(
                line,
                f"{reason} requires the 'variables' extension on the server",
            )

    def lower_script(self, script: ScriptNode) -> list[RoundcubeRule]:
        cmds = list(script.commands)
        idx = 0
        while idx < len(cmds) and cmds[idx].name == "require":
            self._process_require(cmds[idx])
            idx += 1

        for cmd in cmds[idx:]:
            if cmd.name == "require":
                raise SieveUnsupportedError(
                    cmd.line,
                    "'require' must appear before all other commands",
                )

        body = cmds[idx:]
        if not body:
            return []

        return self._lower_command_seq(
            body,
            guard=None,
            is_tail=True,
        )

    def _process_require(self, cmd: CommandNode) -> None:
        if cmd.block is not None or len(cmd.arguments) != 1:
            raise SieveUnsupportedError(cmd.line, "Invalid 'require' syntax")
        exts = _strings_from_arg(cmd.arguments[0], cmd.line)
        for ext in exts:
            low = ext.lower()
            if low in ("comparator-i;octet", "comparator-i;ascii-casemap"):
                self.declared_exts.add(low)
                continue
            if low not in ROUNDCUBE_FORM_EXTENSIONS:
                raise SieveUnsupportedError(
                    cmd.line,
                    f"Extension {ext!r} is not supported by Roundcube filter "
                    "rules",
                )
            if low not in self.ctx.supported_extensions:
                raise SieveUnsupportedError(
                    cmd.line,
                    f"Extension {ext!r} is not supported by this Roundcube "
                    "server",
                )
            self.declared_exts.add(low)

    def _lower_command_seq(
        self,
        cmds: list[CommandNode],
        guard: _BoolExpr | None,
        *,
        is_tail: bool,
    ) -> list[RoundcubeRule]:
        rules: list[RoundcubeRule] = []
        idx = 0
        n = len(cmds)

        while idx < n:
            cmd = cmds[idx]
            if cmd.name == "if":
                chain = [cmd]
                j = idx + 1
                while j < n and cmds[j].name in ("elsif", "else"):
                    chain.append(cmds[j])
                    j += 1
                chain_is_tail = is_tail and (j == n)
                rules.extend(
                    self._lower_if_chain(
                        chain,
                        guard=guard,
                        is_tail=chain_is_tail,
                    )
                )
                idx = j
                continue

            # Group consecutive unconditional actions
            action_cmds: list[CommandNode] = []
            while idx < n and cmds[idx].name not in ("if", "elsif", "else"):
                action_cmds.append(cmds[idx])
                idx += 1
            actions = tuple(self._compile_action(c) for c in action_cmds)
            if guard is None:
                rules.append(
                    RoundcubeRule(
                        name=self._alloc_rule_name(action_cmds[0].rule_name),
                        enabled=True,
                        join="any",
                        tests=(),
                        actions=actions,
                    )
                )
            else:
                rules.extend(
                    self._emit_guarded_rule(
                        expr=guard,
                        actions=actions,
                        enabled=True,
                        preferred_name=action_cmds[0].rule_name,
                        line=action_cmds[0].line,
                    )
                )

        return rules

    def _lower_if_chain(
        self,
        chain: list[CommandNode],
        guard: _BoolExpr | None,
        *,
        is_tail: bool,
    ) -> list[RoundcubeRule]:
        # Single 'if' without elsif/else
        if len(chain) == 1:
            return self._lower_single_if(chain[0], guard=guard, is_tail=is_tail)

        # Clean fast path when top-level (guard is None) and terminal or
        # every non-final branch already ends with stop.
        if guard is None and (
            is_tail
            or all(self._block_ends_in_stop(b.block or ()) for b in chain[:-1])
        ):
            return self._lower_terminal_if_chain(chain)

        # General path using synthetic branch variable
        self._require_variables_for_lowering(
            chain[0].line,
            "Non-terminal or nested if/elsif/else chain",
        )
        branch_var = self._alloc_var("b")
        rules: list[RoundcubeRule] = []

        for idx, branch in enumerate(chain):
            if branch.block is None:
                continue
            not_taken = _var_is_not_yes(branch_var) if idx > 0 else _BoolTrue()
            if branch.name == "else":
                cond: _BoolExpr = _BoolTrue()
            elif branch.test is None:
                raise SieveUnsupportedError(branch.line, "Missing test")
            else:
                cond = self._compile_test(branch.test)

            eff_parts: list[_BoolExpr] = []
            if guard is not None:
                eff_parts.append(guard)
            if idx > 0:
                eff_parts.append(not_taken)
            eff_parts.append(cond)
            combined = _flatten_and(tuple(eff_parts))

            is_last = idx == len(chain) - 1
            block_cmds = list(branch.block)
            if isinstance(combined, _BoolFalse):
                continue

            if not block_cmds:
                if not is_last:
                    rules.extend(
                        self._emit_guarded_rule(
                            expr=combined,
                            actions=(_make_set_yes(branch_var),),
                            enabled=True,
                            preferred_name=branch.rule_name,
                            line=branch.line,
                        )
                    )
                continue

            if self._is_flat_actions_only(block_cmds):
                actions = tuple(self._compile_action(c) for c in block_cmds)
                if not is_last:
                    actions = (_make_set_yes(branch_var), *actions)
                rules.extend(
                    self._emit_guarded_rule(
                        expr=combined,
                        actions=actions,
                        enabled=not branch.is_roundcube_disabled,
                        preferred_name=branch.rule_name,
                        line=branch.line,
                    )
                )
            else:
                pred_var = self._alloc_var("p")
                pre_actions: tuple[RuleAction, ...] = (
                    (_make_set_yes(branch_var), _make_set_yes(pred_var))
                    if not is_last
                    else (_make_set_yes(pred_var),)
                )
                rules.extend(
                    self._emit_guarded_rule(
                        expr=combined,
                        actions=pre_actions,
                        enabled=not branch.is_roundcube_disabled,
                        preferred_name=branch.rule_name,
                        line=branch.line,
                    )
                )
                self._check_nested_match_var_clobber(
                    combined, block_cmds, branch.line
                )
                rules.extend(
                    self._lower_command_seq(
                        block_cmds,
                        guard=_var_is_yes(pred_var),
                        is_tail=False,
                    )
                )

        return rules

    def _lower_terminal_if_chain(
        self, chain: list[CommandNode]
    ) -> list[RoundcubeRule]:
        rules: list[RoundcubeRule] = []
        for idx, branch in enumerate(chain):
            is_last = idx == len(chain) - 1
            block_cmds = list(branch.block or ())
            if branch.name == "else":
                cond: _BoolExpr = _BoolTrue()
            elif branch.test is None:
                raise SieveUnsupportedError(branch.line, "Missing test")
            else:
                cond = self._compile_test(branch.test)

            if isinstance(cond, _BoolFalse):
                continue

            if self._is_flat_actions_only(block_cmds):
                actions = tuple(self._compile_action(c) for c in block_cmds)
                if not is_last and not self._block_ends_in_stop(block_cmds):
                    actions = (*actions, SimpleAction(kind="stop"))
                if not actions:
                    continue
                rules.extend(
                    self._emit_guarded_rule(
                        expr=cond,
                        actions=actions,
                        enabled=not branch.is_roundcube_disabled,
                        preferred_name=branch.rule_name,
                        line=branch.line,
                    )
                )
            else:
                # Nested control flow inside a terminal branch
                self._require_variables_for_lowering(
                    branch.line, "Nested 'if' inside if/elsif/else"
                )
                pred_var = self._alloc_var("p")
                rules.extend(
                    self._emit_guarded_rule(
                        expr=cond,
                        actions=(_make_set_yes(pred_var),),
                        enabled=not branch.is_roundcube_disabled,
                        preferred_name=branch.rule_name,
                        line=branch.line,
                    )
                )
                self._check_nested_match_var_clobber(
                    cond, block_cmds, branch.line
                )
                rules.extend(
                    self._lower_command_seq(
                        block_cmds,
                        guard=_var_is_yes(pred_var),
                        is_tail=is_last,
                    )
                )
                if not is_last and not self._block_ends_in_stop(block_cmds):
                    rules.extend(
                        self._emit_guarded_rule(
                            expr=_var_is_yes(pred_var),
                            actions=(SimpleAction(kind="stop"),),
                            enabled=True,
                            preferred_name=None,
                            line=branch.line,
                        )
                    )
        return rules

    def _lower_single_if(
        self,
        cmd: CommandNode,
        guard: _BoolExpr | None,
        *,
        is_tail: bool,
    ) -> list[RoundcubeRule]:
        if cmd.test is None:
            raise SieveUnsupportedError(cmd.line, "Missing test in 'if'")
        cond = self._compile_test(cmd.test)
        combined = cond if guard is None else _flatten_and((guard, cond))
        if isinstance(combined, _BoolFalse):
            return []
        block_cmds = list(cmd.block or ())
        if not block_cmds:
            return []

        if self._is_flat_actions_only(block_cmds):
            actions = tuple(self._compile_action(c) for c in block_cmds)
            return self._emit_guarded_rule(
                expr=combined,
                actions=actions,
                enabled=not cmd.is_roundcube_disabled,
                preferred_name=cmd.rule_name,
                line=cmd.line,
            )

        self._require_variables_for_lowering(cmd.line, "Nested 'if' statement")
        pred_var = self._alloc_var("p")
        rules = self._emit_guarded_rule(
            expr=combined,
            actions=(_make_set_yes(pred_var),),
            enabled=not cmd.is_roundcube_disabled,
            preferred_name=cmd.rule_name,
            line=cmd.line,
        )
        self._check_nested_match_var_clobber(combined, block_cmds, cmd.line)
        rules.extend(
            self._lower_command_seq(
                block_cmds,
                guard=_var_is_yes(pred_var),
                is_tail=is_tail,
            )
        )
        return rules

    def _check_nested_match_var_clobber(
        self,
        outer_cond: _BoolExpr,
        block_cmds: list[CommandNode],
        line: int,
    ) -> None:
        if not _expr_uses_match_vars_capture(outer_cond):
            return
        seen_inner_match = False
        for cmd in block_cmds:
            if cmd.name in ("if", "elsif") and cmd.test is not None:
                if _expr_uses_match_vars_capture(self._compile_test(cmd.test)):
                    seen_inner_match = True
            elif seen_inner_match:
                act = self._compile_action(cmd)
                if _action_reads_match_vars(act):
                    raise SieveUnsupportedError(
                        cmd.line,
                        "Nested ':matches'/':regex' overwrites match "
                        "variables (${1}, ...) before use in outer block",
                    )

    @staticmethod
    def _is_flat_actions_only(cmds: list[CommandNode]) -> bool:
        return all(c.name not in ("if", "elsif", "else") for c in cmds)

    @staticmethod
    def _block_ends_in_stop(cmds: Sequence[CommandNode]) -> bool:
        return bool(cmds) and cmds[-1].name == "stop"

    def _emit_guarded_rule(
        self,
        expr: _BoolExpr,
        actions: tuple[RuleAction, ...],
        enabled: bool,
        preferred_name: str | None,
        line: int,
    ) -> list[RoundcubeRule]:
        if isinstance(expr, _BoolFalse):
            return []
        if isinstance(expr, _BoolTrue):
            return [
                RoundcubeRule(
                    name=self._alloc_rule_name(preferred_name),
                    enabled=enabled,
                    join="any",
                    tests=(),
                    actions=actions,
                )
            ]
        if isinstance(expr, _BoolLeaf):
            return [
                RoundcubeRule(
                    name=self._alloc_rule_name(preferred_name),
                    enabled=enabled,
                    join="anyof",
                    tests=(expr.test,),
                    actions=actions,
                )
            ]
        if isinstance(expr, _BoolAnd) and all(
            isinstance(i, _BoolLeaf) for i in expr.items
        ):
            tests = tuple(
                i.test for i in expr.items if isinstance(i, _BoolLeaf)
            )
            return [
                RoundcubeRule(
                    name=self._alloc_rule_name(preferred_name),
                    enabled=enabled,
                    join="allof",
                    tests=tests,
                    actions=actions,
                )
            ]
        if isinstance(expr, _BoolOr) and all(
            isinstance(i, _BoolLeaf) for i in expr.items
        ):
            tests = tuple(
                i.test for i in expr.items if isinstance(i, _BoolLeaf)
            )
            return [
                RoundcubeRule(
                    name=self._alloc_rule_name(preferred_name),
                    enabled=enabled,
                    join="anyof",
                    tests=tests,
                    actions=actions,
                )
            ]

        # Mixed allof/anyof nesting: lower sub-expressions with variables
        self._require_variables_for_lowering(
            line, "Mixed nested 'allof'/'anyof' expression"
        )
        rules: list[RoundcubeRule] = []
        top_var = self._lower_bool_to_var(
            expr, guard_var=None, out=rules, line=line
        )
        rules.append(
            RoundcubeRule(
                name=self._alloc_rule_name(preferred_name),
                enabled=enabled,
                join="anyof",
                tests=(_var_is_yes(top_var).test,),
                actions=actions,
            )
        )
        return rules

    def _lower_bool_to_var(
        self,
        expr: _BoolExpr,
        guard_var: str | None,
        out: list[RoundcubeRule],
        line: int,
    ) -> str:
        target_var = self._alloc_var("t")
        if isinstance(expr, _BoolLeaf):
            tests: tuple[RuleTest, ...] = (
                (_var_is_yes(guard_var).test, expr.test)
                if guard_var is not None
                else (expr.test,)
            )
            out.append(
                RoundcubeRule(
                    name=self._alloc_rule_name(None),
                    enabled=True,
                    join="allof" if guard_var is not None else "anyof",
                    tests=tests,
                    actions=(_make_set_yes(target_var),),
                )
            )
            return target_var

        if isinstance(expr, _BoolAnd):
            if all(isinstance(i, _BoolLeaf) for i in expr.items):
                leaf_tests = tuple(
                    i.test for i in expr.items if isinstance(i, _BoolLeaf)
                )
                if guard_var is not None:
                    leaf_tests = (_var_is_yes(guard_var).test, *leaf_tests)
                out.append(
                    RoundcubeRule(
                        name=self._alloc_rule_name(None),
                        enabled=True,
                        join="allof",
                        tests=leaf_tests,
                        actions=(_make_set_yes(target_var),),
                    )
                )
                return target_var

            prev_var = guard_var
            for item in expr.items:
                prev_var = self._lower_bool_to_var(
                    item, guard_var=prev_var, out=out, line=line
                )
            if prev_var is None:
                raise SieveUnsupportedError(line, "Empty boolean conjunction")
            return prev_var

        if isinstance(expr, _BoolOr):
            if guard_var is None and all(
                isinstance(i, _BoolLeaf) for i in expr.items
            ):
                leaf_tests = tuple(
                    i.test for i in expr.items if isinstance(i, _BoolLeaf)
                )
                out.append(
                    RoundcubeRule(
                        name=self._alloc_rule_name(None),
                        enabled=True,
                        join="anyof",
                        tests=leaf_tests,
                        actions=(_make_set_yes(target_var),),
                    )
                )
                return target_var

            for item in expr.items:
                not_yet = _var_is_not_yes(target_var)
                if isinstance(item, _BoolLeaf):
                    cond_tests: list[RuleTest] = []
                    if guard_var is not None:
                        cond_tests.append(_var_is_yes(guard_var).test)
                    cond_tests.append(not_yet.test)
                    cond_tests.append(item.test)
                    out.append(
                        RoundcubeRule(
                            name=self._alloc_rule_name(None),
                            enabled=True,
                            join="allof",
                            tests=tuple(cond_tests),
                            actions=(_make_set_yes(target_var),),
                        )
                    )
                else:
                    sub_guard_var = self._alloc_var("g")
                    g_tests = (
                        (_var_is_yes(guard_var).test, not_yet.test)
                        if guard_var is not None
                        else (not_yet.test,)
                    )
                    out.append(
                        RoundcubeRule(
                            name=self._alloc_rule_name(None),
                            enabled=True,
                            join="allof" if guard_var is not None else "anyof",
                            tests=g_tests,
                            actions=(_make_set_yes(sub_guard_var),),
                        )
                    )
                    sub_res = self._lower_bool_to_var(
                        item, guard_var=sub_guard_var, out=out, line=line
                    )
                    out.append(
                        RoundcubeRule(
                            name=self._alloc_rule_name(None),
                            enabled=True,
                            join="anyof",
                            tests=(_var_is_yes(sub_res).test,),
                            actions=(_make_set_yes(target_var),),
                        )
                    )
            return target_var

        raise SieveUnsupportedError(line, "Unsupported boolean expression")

    def _compile_test(self, node: TestNode) -> _BoolExpr:
        name = node.name
        if name == "true":
            return _BoolTrue()
        if name == "false":
            return _BoolFalse()
        if name == "not":
            return _negate_bool(self._compile_test(node.subtests[0]), node.line)
        if name == "allof":
            return _flatten_and(
                tuple(self._compile_test(s) for s in node.subtests)
            )
        if name == "anyof":
            return _flatten_or(
                tuple(self._compile_test(s) for s in node.subtests)
            )
        if name == "size":
            return _BoolLeaf(self._compile_size_test(node))
        if name == "exists":
            return _BoolLeaf(self._compile_exists_test(node))
        if name == "header":
            return _BoolLeaf(self._compile_header_test(node))
        if name in ("address", "envelope"):
            return _BoolLeaf(self._compile_address_test(node))
        if name == "body":
            return _BoolLeaf(self._compile_body_test(node))
        if name in ("date", "currentdate"):
            return _BoolLeaf(self._compile_date_test(node))
        if name == "string":
            return _BoolLeaf(self._compile_string_test(node))
        if name == "spamtest":
            return _BoolLeaf(self._compile_spamtest_test(node))
        if name == "duplicate":
            return _BoolLeaf(self._compile_duplicate_test(node))

        raise SieveUnsupportedError(
            node.line,
            f"Test {name!r} is not supported by Roundcube filter rules",
        )

    def _parse_match_and_comparator(
        self,
        args: tuple[ArgumentNode, ...],
        idx: int,
        line: int,
    ) -> tuple[str, str, list[ArgumentNode]]:
        match_type = "is"
        comparator = ""
        rest: list[ArgumentNode] = []
        seen_match = False
        i = idx
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                tag = arg.name
                if tag in ("is", "contains", "matches", "regex"):
                    if seen_match:
                        raise SieveUnsupportedError(
                            arg.line, "Multiple match-type tags"
                        )
                    seen_match = True
                    if tag == "regex":
                        self._require_ext("regex", arg.line)
                    match_type = tag
                    i += 1
                    continue
                if tag in ("value", "count"):
                    if seen_match:
                        raise SieveUnsupportedError(
                            arg.line, "Multiple match-type tags"
                        )
                    seen_match = True
                    self._require_ext("relational", arg.line)
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, f"Missing operator after :{tag}"
                        )
                    op = _single_string(args[i + 1], arg.line).lower()
                    if op not in _RELATIONAL_OPS:
                        raise SieveUnsupportedError(
                            arg.line, f"Invalid relational operator {op!r}"
                        )
                    match_type = f"{tag}-{op}"
                    i += 2
                    continue
                if tag == "comparator":
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Missing comparator name"
                        )
                    comp = _single_string(args[i + 1], arg.line)
                    if comp not in _VALID_COMPARATORS:
                        raise SieveUnsupportedError(
                            arg.line,
                            f"Comparator {comp!r} is not supported by "
                            "Roundcube",
                        )
                    if comp == "i;ascii-numeric":
                        self._require_ext(
                            "comparator-i;ascii-numeric", arg.line
                        )
                    comparator = comp
                    i += 2
                    continue
            rest.append(arg)
            i += 1
        return match_type, comparator, rest

    def _compile_size_test(self, node: TestNode) -> SizeTest:
        if len(node.arguments) != 2:
            raise SieveUnsupportedError(node.line, "Invalid 'size' arguments")
        tag, num = node.arguments
        if not isinstance(tag, TagArgument) or tag.name not in (
            "over",
            "under",
        ):
            raise SieveUnsupportedError(
                node.line, "Expected :over or :under in 'size'"
            )
        if not isinstance(num, NumberLiteral):
            raise SieveUnsupportedError(node.line, "Expected number in 'size'")
        raw_upper = num.raw.upper()
        unit: Literal["", "K", "M", "G"] = ""
        digits_part = raw_upper
        if raw_upper[-1] in ("K", "M", "G"):
            unit = raw_upper[-1]  # type: ignore[assignment]
            digits_part = raw_upper[:-1]
        return SizeTest(
            direction=tag.name,  # type: ignore[arg-type]
            size_value=int(digits_part),
            unit=unit,
        )

    def _compile_exists_test(self, node: TestNode) -> ExistsTest:
        mime_part = ""
        mime_type = ""
        mime_param: tuple[str, ...] = ()
        saw_mime = False
        positional: list[ArgumentNode] = []
        i = 0
        args = node.arguments
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name == "mime":
                    self._require_ext("mime", arg.line)
                    saw_mime = True
                    i += 1
                    continue
                if arg.name == "anychild":
                    self._require_ext("mime", arg.line)
                    mime_part = "anychild"
                    i += 1
                    continue
                if arg.name in ("type", "subtype", "contenttype"):
                    self._require_ext("mime", arg.line)
                    mime_type = arg.name
                    i += 1
                    continue
                if arg.name == "param":
                    self._require_ext("mime", arg.line)
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Missing :param value"
                        )
                    mime_type = "param"
                    mime_param = _strings_from_arg(args[i + 1], arg.line)
                    for p in mime_param:
                        _check_trimmed_non_empty(p, arg.line, ":param")
                    i += 2
                    continue
                raise SieveUnsupportedError(
                    arg.line, f"Unsupported tag :{arg.name} in 'exists'"
                )
            positional.append(arg)
            i += 1

        if saw_mime and not mime_type and not mime_part:
            raise SieveUnsupportedError(
                node.line,
                "Bare ':mime' without :anychild/:type/:subtype/:contenttype/"
                ":param is not supported by Roundcube",
            )
        if len(positional) != 1:
            raise SieveUnsupportedError(
                node.line, "Expected header name(s) in 'exists'"
            )
        headers = _strings_from_arg(positional[0], node.line)
        for hdr in headers:
            if not _HEADER_NAME_RE.match(hdr):
                raise SieveUnsupportedError(
                    node.line, f"Invalid header name {hdr!r}"
                )
        return ExistsTest(
            headers=headers,
            mime_part=mime_part,
            mime_type=mime_type,
            mime_param=mime_param,
        )

    def _compile_header_test(self, node: TestNode) -> HeaderTest:
        index: int | None = None
        index_last = False
        mime_part = ""
        mime_type = ""
        mime_param: tuple[str, ...] = ()
        saw_mime = False
        remaining: list[ArgumentNode] = []
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name == "index":
                    self._require_ext("index", arg.line)
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    num_arg = args[i + 1]
                    if not isinstance(num_arg, NumberLiteral):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    index = num_arg.value
                    i += 2
                    continue
                if arg.name == "last":
                    self._require_ext("index", arg.line)
                    index_last = True
                    i += 1
                    continue
                if arg.name == "mime":
                    self._require_ext("mime", arg.line)
                    saw_mime = True
                    i += 1
                    continue
                if arg.name == "anychild":
                    self._require_ext("mime", arg.line)
                    mime_part = "anychild"
                    i += 1
                    continue
                if arg.name in ("type", "subtype", "contenttype"):
                    self._require_ext("mime", arg.line)
                    mime_type = arg.name
                    i += 1
                    continue
                if arg.name == "param":
                    self._require_ext("mime", arg.line)
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Missing :param value"
                        )
                    mime_type = "param"
                    mime_param = _strings_from_arg(args[i + 1], arg.line)
                    for p in mime_param:
                        _check_trimmed_non_empty(p, arg.line, ":param")
                    i += 2
                    continue
            remaining.append(arg)
            i += 1

        if saw_mime and not mime_type and not mime_part:
            raise SieveUnsupportedError(
                node.line,
                "Bare ':mime' without :anychild/:type/:subtype/:contenttype/"
                ":param is not supported by Roundcube",
            )
        if index_last and index is None:
            raise SieveUnsupportedError(
                node.line, "':last' requires ':index' in 'header'"
            )

        match_type, comparator, positional = self._parse_match_and_comparator(
            tuple(remaining), 0, node.line
        )
        for pos_arg in positional:
            if isinstance(pos_arg, TagArgument):
                raise SieveUnsupportedError(
                    pos_arg.line, f"Unsupported tag :{pos_arg.name} in 'header'"
                )
        if len(positional) != 2:
            raise SieveUnsupportedError(
                node.line, "Expected header-list and key-list in 'header'"
            )
        headers = _strings_from_arg(positional[0], node.line)
        patterns = _strings_from_arg(positional[1], node.line)
        for hdr in headers:
            if not _HEADER_NAME_RE.match(hdr):
                raise SieveUnsupportedError(
                    node.line, f"Invalid header name {hdr!r}"
                )
        for pat in patterns:
            _check_trimmed_non_empty(pat, node.line, "header pattern")

        return HeaderTest(
            headers=headers,
            patterns=patterns,
            match_type=match_type,
            comparator=comparator,
            index=index,
            index_last=index_last,
            mime_part=mime_part,
            mime_type=mime_type,
            mime_param=mime_param,
        )

    def _compile_address_test(self, node: TestNode) -> AddressTest:
        kind: Literal["address", "envelope"] = node.name  # type: ignore[assignment]
        if kind == "envelope":
            self._require_ext("envelope", node.line)

        addr_part = "all"
        index: int | None = None
        index_last = False
        mime_part = ""
        mime_type = ""
        mime_param: tuple[str, ...] = ()
        remaining: list[ArgumentNode] = []
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name in ("all", "localpart", "domain", "user", "detail"):
                    if arg.name in ("user", "detail"):
                        self._require_ext("subaddress", arg.line)
                    addr_part = arg.name
                    i += 1
                    continue
                if arg.name == "index":
                    if kind == "envelope":
                        raise SieveUnsupportedError(
                            arg.line, "':index' is invalid with 'envelope'"
                        )
                    self._require_ext("index", arg.line)
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    num_arg = args[i + 1]
                    if not isinstance(num_arg, NumberLiteral):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    index = num_arg.value
                    i += 2
                    continue
                if arg.name == "last":
                    if kind == "envelope":
                        raise SieveUnsupportedError(
                            arg.line, "':last' is invalid with 'envelope'"
                        )
                    self._require_ext("index", arg.line)
                    index_last = True
                    i += 1
                    continue
                if arg.name in (
                    "mime",
                    "anychild",
                    "type",
                    "subtype",
                    "contenttype",
                    "param",
                ):
                    raise SieveUnsupportedError(
                        arg.line,
                        f"':{arg.name}' on '{kind}' is not supported by "
                        "Roundcube filter forms",
                    )
            remaining.append(arg)
            i += 1

        if index_last and index is None:
            raise SieveUnsupportedError(
                node.line, "':last' requires ':index' in 'address'"
            )

        match_type, comparator, positional = self._parse_match_and_comparator(
            tuple(remaining), 0, node.line
        )
        for p in positional:
            if isinstance(p, TagArgument):
                raise SieveUnsupportedError(
                    p.line, f"Unsupported tag :{p.name} in '{kind}'"
                )
        if len(positional) != 2:
            raise SieveUnsupportedError(
                node.line, f"Expected header-list and key-list in '{kind}'"
            )
        headers = _strings_from_arg(positional[0], node.line)
        patterns = _strings_from_arg(positional[1], node.line)
        for hdr in headers:
            if not _HEADER_NAME_RE.match(hdr):
                raise SieveUnsupportedError(
                    node.line, f"Invalid header name {hdr!r}"
                )
            if hdr.lower() not in _ADDR_HEADERS:
                raise SieveUnsupportedError(
                    node.line,
                    f"Header {hdr!r} in '{kind}' is outside Roundcube's "
                    "address header list",
                )
        for pat in patterns:
            _check_trimmed_non_empty(pat, node.line, f"{kind} pattern")

        return AddressTest(
            kind=kind,
            headers=headers,
            patterns=patterns,
            address_part=addr_part,
            match_type=match_type,
            comparator=comparator,
            index=index,
            index_last=index_last,
            mime_part=mime_part,
            mime_type=mime_type,
            mime_param=mime_param,
        )

    def _compile_body_test(self, node: TestNode) -> BodyTest:
        self._require_ext("body", node.line)
        transform: Literal["text", "raw", "content"] = "text"
        content_types: tuple[str, ...] = ()
        remaining: list[ArgumentNode] = []
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name in ("text", "raw"):
                    transform = arg.name  # type: ignore[assignment]
                    i += 1
                    continue
                if arg.name == "content":
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Missing content-type after :content"
                        )
                    transform = "content"
                    content_types = _strings_from_arg(args[i + 1], arg.line)
                    i += 2
                    continue
            remaining.append(arg)
            i += 1

        match_type, comparator, positional = self._parse_match_and_comparator(
            tuple(remaining), 0, node.line
        )
        for p in positional:
            if isinstance(p, TagArgument):
                raise SieveUnsupportedError(
                    p.line, f"Unsupported tag :{p.name} in 'body'"
                )
        if len(positional) != 1:
            raise SieveUnsupportedError(
                node.line, "Expected key-list in 'body'"
            )
        patterns = _strings_from_arg(positional[0], node.line)
        for pat in patterns:
            _check_trimmed_non_empty(pat, node.line, "body pattern")
        return BodyTest(
            patterns=patterns,
            transform=transform,
            content_types=content_types,
            match_type=match_type,
            comparator=comparator,
        )

    def _compile_date_test(self, node: TestNode) -> DateTest:
        self._require_ext("date", node.line)
        is_current = node.name == "currentdate"
        index: int | None = None
        index_last = False
        remaining: list[ArgumentNode] = []
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name in ("zone", "originalzone"):
                    raise SieveUnsupportedError(
                        arg.line,
                        f"':{arg.name}' on '{node.name}' is not supported by "
                        "Roundcube filter forms",
                    )
                if arg.name == "index":
                    if is_current:
                        raise SieveUnsupportedError(
                            arg.line, "':index' is invalid on 'currentdate'"
                        )
                    self._require_ext("index", arg.line)
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    num_arg = args[i + 1]
                    if not isinstance(num_arg, NumberLiteral):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    index = num_arg.value
                    i += 2
                    continue
                if arg.name == "last":
                    if is_current:
                        raise SieveUnsupportedError(
                            arg.line, "':last' is invalid on 'currentdate'"
                        )
                    self._require_ext("index", arg.line)
                    index_last = True
                    i += 1
                    continue
            remaining.append(arg)
            i += 1

        if index_last and index is None:
            raise SieveUnsupportedError(
                node.line, "':last' requires ':index' in 'date'"
            )

        match_type, comparator, positional = self._parse_match_and_comparator(
            tuple(remaining), 0, node.line
        )
        for p in positional:
            if isinstance(p, TagArgument):
                raise SieveUnsupportedError(
                    p.line, f"Unsupported tag :{p.name} in '{node.name}'"
                )

        expected = 2 if is_current else 3
        if len(positional) != expected:
            raise SieveUnsupportedError(
                node.line, f"Invalid positional arguments in '{node.name}'"
            )

        if is_current:
            header = ""
            part = _single_string(positional[0], node.line).lower()
            patterns = _strings_from_arg(positional[1], node.line)
        else:
            header = _single_string(positional[0], node.line)
            if not _HEADER_NAME_RE.match(header):
                raise SieveUnsupportedError(
                    node.line, f"Invalid date header {header!r}"
                )
            part = _single_string(positional[1], node.line).lower()
            patterns = _strings_from_arg(positional[2], node.line)

        if part not in _DATE_PART_PATTERNS:
            raise SieveUnsupportedError(
                node.line, f"Unsupported date-part {part!r}"
            )
        for pat in patterns:
            _check_trimmed_non_empty(pat, node.line, "date key")
            if match_type.startswith("count-"):
                if not pat.isdigit():
                    raise SieveUnsupportedError(
                        node.line, f"Invalid count value {pat!r}"
                    )
            elif match_type not in (
                "regex",
                "matches",
            ) and not _DATE_PART_PATTERNS[part].match(pat):
                raise SieveUnsupportedError(
                    node.line,
                    f"Date key {pat!r} does not match Roundcube "
                    f"format for {part!r}",
                )

        return DateTest(
            is_currentdate=is_current,
            header=header,
            part=part,
            patterns=patterns,
            match_type=match_type,
            comparator=comparator,
            index=index,
            index_last=index_last,
        )

    def _compile_string_test(self, node: TestNode) -> StringTest:
        self._require_ext("variables", node.line)
        match_type, comparator, positional = self._parse_match_and_comparator(
            node.arguments, 0, node.line
        )
        for p in positional:
            if isinstance(p, TagArgument):
                raise SieveUnsupportedError(
                    p.line, f"Unsupported tag :{p.name} in 'string'"
                )
        if len(positional) != 2:
            raise SieveUnsupportedError(
                node.line, "Expected source and key-list in 'string'"
            )
        sources = _strings_from_arg(positional[0], node.line)
        patterns = _strings_from_arg(positional[1], node.line)
        for pat in patterns:
            _check_trimmed_non_empty(pat, node.line, "string pattern")
        return StringTest(
            sources=sources,
            patterns=patterns,
            match_type=match_type,
            comparator=comparator,
        )

    def _compile_spamtest_test(self, node: TestNode) -> SpamtestTest:
        self._require_ext("spamtest", node.line)
        for arg in node.arguments:
            if isinstance(arg, TagArgument) and arg.name == "percent":
                raise SieveUnsupportedError(
                    arg.line,
                    "':percent' in 'spamtest' is not supported by Roundcube",
                )
        match_type, _comp, positional = self._parse_match_and_comparator(
            node.arguments, 0, node.line
        )
        for p in positional:
            if isinstance(p, TagArgument):
                raise SieveUnsupportedError(
                    p.line, f"Unsupported tag :{p.name} in 'spamtest'"
                )
        if len(positional) != 1:
            raise SieveUnsupportedError(
                node.line, "Expected target in 'spamtest'"
            )
        target = _single_string(positional[0], node.line)
        if not target.isdigit() or not (0 <= int(target) <= 10):
            raise SieveUnsupportedError(
                node.line,
                f"Spamtest target {target!r} must be 0..10 in Roundcube",
            )
        if target == "0" and match_type in ("is", "value-eq"):
            return SpamtestTest(op="", target="0")
        if not match_type.startswith("value-"):
            raise SieveUnsupportedError(
                node.line,
                "Roundcube 'spamtest' requires :value relational operator",
            )
        if target == "0":
            raise SieveUnsupportedError(
                node.line,
                "Roundcube 'spamtest' relational target must be 1..10",
            )
        return SpamtestTest(op=match_type, target=target)

    def _compile_duplicate_test(self, node: TestNode) -> DuplicateTest:
        self._require_ext("duplicate", node.line)
        handle = ""
        header = ""
        uniqueid = ""
        seconds = ""
        last = False
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if not isinstance(arg, TagArgument):
                raise SieveUnsupportedError(
                    node.line, "Unexpected positional argument in 'duplicate'"
                )
            if arg.name == "last":
                last = True
                i += 1
                continue
            if i + 1 >= len(args):
                raise SieveUnsupportedError(
                    arg.line, f"Missing value after :{arg.name}"
                )
            if arg.name == "handle":
                handle = _single_string(args[i + 1], arg.line)
                i += 2
            elif arg.name == "header":
                header = _single_string(args[i + 1], arg.line)
                i += 2
            elif arg.name == "uniqueid":
                uniqueid = _single_string(args[i + 1], arg.line)
                i += 2
            elif arg.name == "seconds":
                val = args[i + 1]
                if not isinstance(val, NumberLiteral):
                    raise SieveUnsupportedError(
                        arg.line, "Expected number after :seconds"
                    )
                seconds = str(val.value)
                i += 2
            else:
                raise SieveUnsupportedError(
                    arg.line, f"Unsupported tag :{arg.name} in 'duplicate'"
                )
        if header and uniqueid:
            raise SieveUnsupportedError(
                node.line,
                "'duplicate' cannot specify both :header and :uniqueid",
            )
        return DuplicateTest(
            handle=handle,
            header=header,
            uniqueid=uniqueid,
            seconds=seconds,
            last=last,
        )

    def _compile_action(self, node: CommandNode) -> RuleAction:
        if node.block is not None:
            raise SieveUnsupportedError(
                node.line, f"Unexpected block on '{node.name}'"
            )
        name = node.name
        if name in ("keep", "discard", "stop"):
            if node.arguments:
                raise SieveUnsupportedError(
                    node.line,
                    f"Arguments on '{name}' are not supported by Roundcube",
                )
            return SimpleAction(kind=name)  # type: ignore[arg-type]

        if name == "fileinto":
            return self._compile_fileinto(node)
        if name == "redirect":
            return self._compile_redirect(node)
        if name in ("reject", "ereject"):
            return self._compile_reject(node)
        if name in ("setflag", "addflag", "removeflag"):
            return self._compile_flag_action(node)
        if name == "addheader":
            return self._compile_addheader(node)
        if name == "deleteheader":
            return self._compile_deleteheader(node)
        if name == "vacation":
            return self._compile_vacation(node)
        if name == "set":
            return self._compile_set(node)
        if name == "notify":
            return self._compile_notify(node)

        raise SieveUnsupportedError(
            node.line,
            f"Command {name!r} is not supported by Roundcube filter rules",
        )

    def _compile_fileinto(self, node: CommandNode) -> FileintoAction:
        self._require_ext("fileinto", node.line)
        copy = False
        positional: list[ArgumentNode] = []
        for arg in node.arguments:
            if isinstance(arg, TagArgument):
                if arg.name == "copy":
                    self._require_ext("copy", arg.line)
                    copy = True
                    continue
                raise SieveUnsupportedError(
                    arg.line,
                    f"Tag :{arg.name} on 'fileinto' is not supported by "
                    "Roundcube",
                )
            positional.append(arg)
        if len(positional) != 1:
            raise SieveUnsupportedError(
                node.line, "Expected mailbox argument in 'fileinto'"
            )
        mailbox = _single_string(positional[0], node.line)
        _check_no_html_tags(mailbox, node.line, "fileinto mailbox")
        return FileintoAction(mailbox=mailbox, copy=copy)

    def _compile_redirect(self, node: CommandNode) -> RedirectAction:
        if "redirect" in self.ctx.disabled_actions:
            raise SieveUnsupportedError(
                node.line, "'redirect' is disabled on Roundcube server"
            )
        copy = False
        positional: list[ArgumentNode] = []
        for arg in node.arguments:
            if isinstance(arg, TagArgument):
                if arg.name == "copy":
                    self._require_ext("copy", arg.line)
                    copy = True
                    continue
                raise SieveUnsupportedError(
                    arg.line,
                    f"Tag :{arg.name} on 'redirect' is not supported",
                )
            positional.append(arg)
        if len(positional) != 1:
            raise SieveUnsupportedError(
                node.line, "Expected email address in 'redirect'"
            )
        addr = _single_string(positional[0], node.line).strip()
        if not _EMAIL_RE.match(addr) or "${" in addr:
            raise SieveUnsupportedError(
                node.line,
                f"Redirect target {addr!r} must be a valid email address",
            )
        if self.ctx.redirect_domains:
            domain = addr.rsplit("@", 1)[1]
            if domain not in self.ctx.redirect_domains:
                raise SieveUnsupportedError(
                    node.line,
                    f"Redirect domain {domain!r} is not in Roundcube's "
                    "allowed managesieve_domains",
                )
        return RedirectAction(address=addr, copy=copy)

    def _compile_reject(self, node: CommandNode) -> RejectAction:
        is_ereject = node.name == "ereject"
        self._require_ext(node.name, node.line)
        if len(node.arguments) != 1:
            raise SieveUnsupportedError(
                node.line, f"Expected reason string in '{node.name}'"
            )
        reason = _single_string(node.arguments[0], node.line)
        if reason != reason.strip():
            raise SieveUnsupportedError(
                node.line,
                f"Leading/trailing whitespace in '{node.name}' reason is "
                "trimmed by Roundcube",
            )
        _check_no_html_tags(reason, node.line, f"'{node.name}' reason")
        return RejectAction(reason=reason, is_ereject=is_ereject)

    def _compile_flag_action(self, node: CommandNode) -> FlagAction:
        self._require_any_ext(("imap4flags", "imapflags"), node.line)
        if len(node.arguments) != 1:
            raise SieveUnsupportedError(
                node.line,
                f"Roundcube '{node.name}' requires a single flag string/list "
                "(named flag variables are not supported)",
            )
        flags = _strings_from_arg(node.arguments[0], node.line)
        if not flags or any(f == "" for f in flags):
            raise SieveUnsupportedError(
                node.line, f"Empty flag in '{node.name}' is rejected"
            )
        return FlagAction(
            kind=node.name,  # type: ignore[arg-type]
            flags=flags,
        )

    def _compile_addheader(self, node: CommandNode) -> AddheaderAction:
        self._require_ext("editheader", node.line)
        last = False
        positional: list[ArgumentNode] = []
        for arg in node.arguments:
            if isinstance(arg, TagArgument):
                if arg.name == "last":
                    last = True
                    continue
                raise SieveUnsupportedError(
                    arg.line, f"Unsupported tag :{arg.name} in 'addheader'"
                )
            positional.append(arg)
        if len(positional) != 2:
            raise SieveUnsupportedError(
                node.line, "Expected header name and value in 'addheader'"
            )
        hdr_name = _single_string(positional[0], node.line)
        if not _EDITHEADER_NAME_RE.match(hdr_name):
            raise SieveUnsupportedError(
                node.line,
                f"Header name {hdr_name!r} violates Roundcube addheader rules",
            )
        hdr_val = _single_string(positional[1], node.line)
        if hdr_val == "":
            raise SieveUnsupportedError(
                node.line, "Empty 'addheader' value is rejected by Roundcube"
            )
        return AddheaderAction(name=hdr_name, value=hdr_val, last=last)

    def _compile_deleteheader(self, node: CommandNode) -> DeleteheaderAction:
        self._require_ext("editheader", node.line)
        index = ""
        last = False
        remaining: list[ArgumentNode] = []
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name == "index":
                    if i + 1 >= len(args):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    num_arg = args[i + 1]
                    if not isinstance(num_arg, NumberLiteral):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :index"
                        )
                    index = str(num_arg.value)
                    i += 2
                    continue
                if arg.name == "last":
                    last = True
                    i += 1
                    continue
            remaining.append(arg)
            i += 1

        if last and not index:
            raise SieveUnsupportedError(
                node.line, "Roundcube 'deleteheader :last' requires ':index'"
            )

        match_type, comparator, positional = self._parse_match_and_comparator(
            tuple(remaining), 0, node.line
        )
        for p in positional:
            if isinstance(p, TagArgument):
                raise SieveUnsupportedError(
                    p.line, f"Unsupported tag :{p.name} in 'deleteheader'"
                )
        if len(positional) not in (1, 2):
            raise SieveUnsupportedError(
                node.line, "Invalid arguments in 'deleteheader'"
            )
        hdr_name = _single_string(positional[0], node.line)
        if not _EDITHEADER_NAME_RE.match(hdr_name):
            raise SieveUnsupportedError(
                node.line,
                f"Header name {hdr_name!r} violates Roundcube deleteheader "
                "rules",
            )
        patterns: tuple[str, ...] = ()
        if len(positional) == 2:
            patterns = _strings_from_arg(positional[1], node.line)
        return DeleteheaderAction(
            name=hdr_name,
            patterns=patterns,
            match_type=match_type,
            comparator=comparator,
            index=index,
            last=last,
        )

    def _compile_vacation(self, node: CommandNode) -> VacationAction:
        self._require_any_ext(("vacation", "vacation-seconds"), node.line)
        subject = ""
        from_addr = ""
        addresses: tuple[str, ...] = ()
        interval = ""
        interval_type: Literal["days", "seconds"] = "days"
        positional: list[ArgumentNode] = []
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name in ("handle", "mime"):
                    raise SieveUnsupportedError(
                        arg.line,
                        f"Tag :{arg.name} on 'vacation' is not supported by "
                        "Roundcube",
                    )
                if i + 1 >= len(args):
                    raise SieveUnsupportedError(
                        arg.line, f"Missing value after :{arg.name}"
                    )
                if arg.name == "days":
                    val = args[i + 1]
                    if not isinstance(val, NumberLiteral):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :days"
                        )
                    interval = str(val.value)
                    interval_type = "days"
                    i += 2
                    continue
                if arg.name == "seconds":
                    self._require_ext("vacation-seconds", arg.line)
                    val = args[i + 1]
                    if not isinstance(val, NumberLiteral):
                        raise SieveUnsupportedError(
                            arg.line, "Expected number after :seconds"
                        )
                    interval = str(val.value)
                    interval_type = "seconds"
                    i += 2
                    continue
                if arg.name == "subject":
                    subject = _single_string(args[i + 1], arg.line)
                    i += 2
                    continue
                if arg.name == "from":
                    from_addr = _single_string(args[i + 1], arg.line).strip()
                    if not _EMAIL_RE.match(from_addr):
                        raise SieveUnsupportedError(
                            arg.line,
                            f"Invalid vacation :from email {from_addr!r}",
                        )
                    i += 2
                    continue
                if arg.name == "addresses":
                    addresses = _strings_from_arg(args[i + 1], arg.line)
                    for a in addresses:
                        if not _EMAIL_RE.match(a.strip()):
                            raise SieveUnsupportedError(
                                arg.line, f"Invalid vacation address {a!r}"
                            )
                    i += 2
                    continue
                raise SieveUnsupportedError(
                    arg.line, f"Unsupported tag :{arg.name} in 'vacation'"
                )
            positional.append(arg)
            i += 1

        if len(positional) != 1:
            raise SieveUnsupportedError(
                node.line, "Expected reason string in 'vacation'"
            )
        reason = _single_string(positional[0], node.line)
        _check_trimmed_non_empty(reason, node.line, "vacation reason")
        return VacationAction(
            reason=reason,
            subject=subject,
            from_addr=from_addr,
            addresses=tuple(a.strip() for a in addresses),
            interval=interval,
            interval_type=interval_type,
        )

    def _compile_set(self, node: CommandNode) -> SetAction:
        self._require_ext("variables", node.line)
        mods: list[str] = []
        positional: list[ArgumentNode] = []
        valid_mods = {
            "lower",
            "upper",
            "lowerfirst",
            "upperfirst",
            "quotewildcard",
            "length",
            "encodeurl",
        }
        for arg in node.arguments:
            if isinstance(arg, TagArgument):
                if arg.name not in valid_mods:
                    raise SieveUnsupportedError(
                        arg.line, f"Unsupported 'set' modifier :{arg.name}"
                    )
                mods.append(arg.name)
                continue
            positional.append(arg)
        if len(positional) != 2:
            raise SieveUnsupportedError(
                node.line, "Expected variable name and value in 'set'"
            )
        var_name = _single_string(positional[0], node.line)
        if not _VAR_NAME_RE.match(var_name):
            raise SieveUnsupportedError(
                node.line,
                f"Variable name {var_name!r} must match [0-9a-zA-Z_]+",
            )
        var_val = _single_string(positional[1], node.line)
        if var_val == "":
            raise SieveUnsupportedError(
                node.line, "Empty 'set' variable value is rejected by Roundcube"
            )
        return SetAction(name=var_name, value=var_val, modifiers=tuple(mods))

    def _compile_notify(self, node: CommandNode) -> NotifyAction:
        self._require_any_ext(("enotify", "notify"), node.line)
        message = ""
        from_addr = ""
        importance = "2"
        options: tuple[str, ...] = ()
        method_uri = ""
        positional: list[ArgumentNode] = []
        args = node.arguments
        i = 0
        while i < len(args):
            arg = args[i]
            if isinstance(arg, TagArgument):
                if arg.name == "id":
                    raise SieveUnsupportedError(
                        arg.line, "':id' in 'notify' is not supported"
                    )
                if arg.name in ("high", "normal", "low"):
                    importance = {"high": "1", "normal": "2", "low": "3"}[
                        arg.name
                    ]
                    i += 1
                    continue
                if i + 1 >= len(args):
                    raise SieveUnsupportedError(
                        arg.line, f"Missing value after :{arg.name}"
                    )
                if arg.name == "importance":
                    imp_val = _single_string(args[i + 1], arg.line)
                    if imp_val not in ("1", "2", "3"):
                        raise SieveUnsupportedError(
                            arg.line,
                            f"Invalid notify :importance {imp_val!r}",
                        )
                    importance = imp_val
                    i += 2
                    continue
                if arg.name == "message":
                    message = _single_string(args[i + 1], arg.line)
                    i += 2
                    continue
                if arg.name == "from":
                    from_addr = _single_string(args[i + 1], arg.line).strip()
                    if from_addr and not _EMAIL_RE.match(from_addr):
                        raise SieveUnsupportedError(
                            arg.line, f"Invalid notify :from {from_addr!r}"
                        )
                    i += 2
                    continue
                if arg.name == "options":
                    options = _strings_from_arg(args[i + 1], arg.line)
                    i += 2
                    continue
                if arg.name == "method":
                    method_uri = _single_string(args[i + 1], arg.line)
                    i += 2
                    continue
                raise SieveUnsupportedError(
                    arg.line, f"Unsupported tag :{arg.name} in 'notify'"
                )
            positional.append(arg)
            i += 1

        if not method_uri:
            if len(positional) != 1:
                raise SieveUnsupportedError(
                    node.line, "Expected method URI in 'notify'"
                )
            method_uri = _single_string(positional[0], node.line)

        if ":" not in method_uri:
            raise SieveUnsupportedError(
                node.line, f"Invalid notify method URI {method_uri!r}"
            )
        method_scheme, target = method_uri.split(":", 1)
        method_scheme_low = method_scheme.lower()
        if (
            self.ctx.notify_methods
            and method_scheme_low not in self.ctx.notify_methods
        ):
            raise SieveUnsupportedError(
                node.line,
                f"Notify method {method_scheme!r} is not configured on "
                "Roundcube",
            )
        if not target:
            raise SieveUnsupportedError(
                node.line, "Notify target cannot be empty"
            )
        return NotifyAction(
            method=method_scheme_low,
            target=target,
            message=message,
            from_addr=from_addr,
            importance=importance,
            options=options,
        )


def compile_sieve_to_rules(
    source: str,
    context: LoweringContext | None = None,
) -> list[RoundcubeRule]:
    """Parse, strictly validate, and lower *source* into Roundcube rules."""
    from roundcube_managesieve_bridge.sieve.parser import parse_script

    script = parse_script(source)
    ctx = context or LoweringContext()
    lowerer = _Lowerer(ctx=ctx)
    return lowerer.lower_script(script)
