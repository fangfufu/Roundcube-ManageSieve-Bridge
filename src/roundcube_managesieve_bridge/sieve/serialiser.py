"""Serialise ``RoundcubeRule`` sequences back to RFC 5228 Sieve text."""

from __future__ import annotations

from collections.abc import Sequence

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
    TrueTest,
    VacationAction,
)


def _escape_string(value: str) -> str:
    if "\n" in value or "\r" in value or "\0" in value:
        lines = value.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        stuffed = [f".{ln}" if ln.startswith(".") else ln for ln in lines]
        body = "\r\n".join(stuffed)
        return f"text:\r\n{body}\r\n.\r\n"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _escape_string_list(values: Sequence[str]) -> str:
    if len(values) == 1:
        return _escape_string(values[0])
    return "[" + ", ".join(_escape_string(v) for v in values) + "]"


def _format_operator(match_type: str, comparator: str, exts: set[str]) -> str:
    out = ""
    if match_type.startswith(("value-", "count-")):
        exts.add("relational")
        tag, op = match_type.split("-", 1)
        out += f" :{tag} {_escape_string(op)}"
    elif match_type:
        if match_type == "regex":
            exts.add("regex")
        out += f" :{match_type}"

    if comparator:
        if comparator == "i;ascii-numeric":
            exts.add("relational")
            exts.add("comparator-i;ascii-numeric")
        if comparator != "i;ascii-casemap":
            out += f" :comparator {_escape_string(comparator)}"
    return out


def _format_mime(
    mime_part: str,
    mime_type: str,
    mime_param: Sequence[str],
    exts: set[str],
) -> str:
    if not mime_part and not mime_type:
        return ""
    exts.add("mime")
    out = " :mime"
    if mime_part == "anychild":
        out += " :anychild"
    if mime_type:
        out += f" :{mime_type}"
        if mime_type == "param" and mime_param:
            out += " " + _escape_string_list(mime_param)
    return out


def _format_index(index: int | None, index_last: bool, exts: set[str]) -> str:
    if index is None:
        return ""
    exts.add("index")
    out = f" :index {index}"
    if index_last:
        out += " :last"
    return out


def _serialise_test(test: RuleTest, exts: set[str]) -> str:
    if isinstance(test, TrueTest):
        return "false" if test.not_flag else "true"

    if isinstance(test, SizeTest):
        return f"size :{test.direction} {test.size_value}{test.unit}"

    if isinstance(test, SpamtestTest):
        exts.add("spamtest")
        op = test.op or "value-eq"
        target = test.target or "0"
        return (
            f"spamtest{_format_operator(op, 'i;ascii-numeric', exts)} "
            f"{_escape_string(target)}"
        )

    if isinstance(test, ExistsTest):
        prefix = "not " if test.not_flag else ""
        mime = _format_mime(
            test.mime_part, test.mime_type, test.mime_param, exts
        )
        return f"{prefix}exists{mime} {_escape_string_list(test.headers)}"

    if isinstance(test, HeaderTest):
        prefix = "not " if test.not_flag else ""
        mime = _format_mime(
            test.mime_part, test.mime_type, test.mime_param, exts
        )
        idx = _format_index(test.index, test.index_last, exts)
        op = _format_operator(test.match_type, test.comparator, exts)
        return (
            f"{prefix}header{mime}{idx}{op} "
            f"{_escape_string_list(test.headers)} "
            f"{_escape_string_list(test.patterns)}"
        )

    if isinstance(test, AddressTest):
        if test.kind == "envelope":
            exts.add("envelope")
        prefix = "not " if test.not_flag else ""
        mime = (
            _format_mime(test.mime_part, test.mime_type, test.mime_param, exts)
            if test.kind == "address"
            else ""
        )
        idx = (
            _format_index(test.index, test.index_last, exts)
            if test.kind == "address"
            else ""
        )
        part = ""
        if test.address_part in ("localpart", "domain", "user", "detail"):
            part = f" :{test.address_part}"
            if test.address_part in ("user", "detail"):
                exts.add("subaddress")
        op = _format_operator(test.match_type, test.comparator, exts)
        return (
            f"{prefix}{test.kind}{mime}{idx}{part}{op} "
            f"{_escape_string_list(test.headers)} "
            f"{_escape_string_list(test.patterns)}"
        )

    if isinstance(test, BodyTest):
        exts.add("body")
        prefix = "not " if test.not_flag else ""
        trans = f" :{test.transform}"
        if test.transform == "content" and test.content_types:
            trans += " " + _escape_string_list(test.content_types)
        op = _format_operator(test.match_type, test.comparator, exts)
        return f"{prefix}body{trans}{op} {_escape_string_list(test.patterns)}"

    if isinstance(test, DateTest):
        exts.add("date")
        prefix = "not " if test.not_flag else ""
        kind = "currentdate" if test.is_currentdate else "date"
        idx = (
            ""
            if test.is_currentdate
            else _format_index(test.index, test.index_last, exts)
        )
        op = _format_operator(test.match_type, test.comparator, exts)
        hdr = "" if test.is_currentdate else f" {_escape_string(test.header)}"
        return (
            f"{prefix}{kind}{idx}{op}{hdr} "
            f"{_escape_string(test.part)} {_escape_string_list(test.patterns)}"
        )

    if isinstance(test, StringTest):
        exts.add("variables")
        prefix = "not " if test.not_flag else ""
        op = _format_operator(test.match_type, test.comparator, exts)
        return (
            f"{prefix}string{op} "
            f"{_escape_string_list(test.sources)} "
            f"{_escape_string_list(test.patterns)}"
        )

    if isinstance(test, DuplicateTest):
        exts.add("duplicate")
        prefix = "not " if test.not_flag else ""
        parts = [f"{prefix}duplicate"]
        if test.handle:
            parts.append(f":handle {_escape_string(test.handle)}")
        if test.uniqueid:
            parts.append(f":uniqueid {_escape_string(test.uniqueid)}")
        if test.header:
            parts.append(f":header {_escape_string(test.header)}")
        if test.seconds:
            parts.append(f":seconds {int(test.seconds)}")
        if test.last:
            parts.append(":last")
        return " ".join(parts)

    return "true"


def _serialise_action(action: RuleAction, exts: set[str]) -> str:
    if isinstance(action, FileintoAction):
        exts.add("fileinto")
        copy_flag = ":copy " if action.copy else ""
        if action.copy:
            exts.add("copy")
        return f"fileinto {copy_flag}{_escape_string(action.mailbox)};"

    if isinstance(action, RedirectAction):
        copy_flag = ":copy " if action.copy else ""
        if action.copy:
            exts.add("copy")
        return f"redirect {copy_flag}{_escape_string(action.address)};"

    if isinstance(action, RejectAction):
        kind = "ereject" if action.is_ereject else "reject"
        exts.add(kind)
        return f"{kind} {_escape_string(action.reason)};"

    if isinstance(action, SimpleAction):
        return f"{action.kind};"

    if isinstance(action, FlagAction):
        exts.add("imap4flags")
        return f"{action.kind} {_escape_string_list(action.flags)};"

    if isinstance(action, AddheaderAction):
        exts.add("editheader")
        last_flag = " :last" if action.last else ""
        return (
            f"addheader{last_flag} {_escape_string(action.name)} "
            f"{_escape_string(action.value)};"
        )

    if isinstance(action, DeleteheaderAction):
        exts.add("editheader")
        parts = ["deleteheader"]
        if action.index:
            parts.append(f":index {int(action.index)}")
        if action.last and action.index:
            parts.append(":last")
        op = _format_operator(
            action.match_type, action.comparator, exts
        ).strip()
        if op:
            parts.append(op)
        parts.append(_escape_string(action.name))
        if action.patterns:
            parts.append(_escape_string_list(action.patterns))
        return " ".join(parts) + ";"

    if isinstance(action, VacationAction):
        if action.interval and action.interval_type == "seconds":
            exts.add("vacation-seconds")
        else:
            exts.add("vacation")
        parts = ["vacation"]
        if action.interval:
            parts.append(f":{action.interval_type} {int(action.interval)}")
        if action.addresses:
            parts.append(f":addresses {_escape_string_list(action.addresses)}")
        if action.subject:
            parts.append(f":subject {_escape_string(action.subject)}")
        if action.from_addr:
            parts.append(f":from {_escape_string(action.from_addr)}")
        parts.append(_escape_string(action.reason))
        return " ".join(parts) + ";"

    if isinstance(action, SetAction):
        exts.add("variables")
        mods = "".join(f":{m} " for m in action.modifiers)
        return (
            f"set {mods}{_escape_string(action.name)} "
            f"{_escape_string(action.value)};"
        )

    if isinstance(action, NotifyAction):
        exts.add("enotify")
        parts = ["notify"]
        if action.importance and action.importance != "2":
            parts.append(f":importance {_escape_string(action.importance)}")
        if action.options:
            parts.append(f":options {_escape_string_list(action.options)}")
        if action.from_addr:
            parts.append(f":from {_escape_string(action.from_addr)}")
        if action.message:
            parts.append(f":message {_escape_string(action.message)}")
        parts.append(_escape_string(f"{action.method}:{action.target}"))
        return " ".join(parts) + ";"

    return "keep;"


def serialise_rules_to_sieve(rules: Sequence[RoundcubeRule]) -> str:
    """Serialise *rules* to an RFC 5228 Sieve script string."""
    if not rules:
        return ""

    exts: set[str] = set()
    blocks: list[str] = []

    for rule in rules:
        lines: list[str] = []
        if rule.name:
            clean_name = rule.name.replace("\r", " ").replace("\n", " ")
            lines.append(f"# rule:[{clean_name}]")

        if rule.join == "any" or not rule.tests:
            test_expr = "true"
        elif len(rule.tests) == 1:
            test_expr = _serialise_test(rule.tests[0], exts)
        else:
            rendered = ", ".join(_serialise_test(t, exts) for t in rule.tests)
            test_expr = f"{rule.join} ({rendered})"

        disabled_prefix = "false # " if not rule.enabled else ""
        lines.append(f"if {disabled_prefix}{test_expr}")
        lines.append("{")
        for action in rule.actions:
            lines.append(f"\t{_serialise_action(action, exts)}")
        lines.append("}")
        blocks.append("\n".join(lines))

    if "vacation-seconds" in exts and "vacation" in exts:
        exts.remove("vacation")

    header = ""
    if exts:
        sorted_exts = ", ".join(f'"{e}"' for e in sorted(exts))
        header = f"require [{sorted_exts}];\n"

    return header + "\n".join(blocks) + "\n"
