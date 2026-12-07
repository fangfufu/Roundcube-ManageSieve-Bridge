"""Decode Roundcube filter-editor HTML forms into ``RoundcubeRule`` objects."""

from __future__ import annotations

import re
from typing import Literal

from bs4 import BeautifulSoup, Tag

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
from roundcube_managesieve_bridge.sieve.utf7_imap import decode_utf7_imap

_INDEXED_NAME_RE = re.compile(r"^(.+)\[(\d+)\](?:\[\])?$")


def _selected_value(select: Tag) -> str:
    opt = select.find("option", selected=True)
    if isinstance(opt, Tag) and opt.get("value") is not None:
        return str(opt["value"])
    first = select.find("option")
    if isinstance(first, Tag) and first.get("value") is not None:
        return str(first["value"])
    return ""


def _list_textarea_values(tag: Tag) -> tuple[str, ...]:
    text = tag.get_text()
    if not text:
        return ()
    return tuple(line for line in text.splitlines() if line != "")


def _split_not_operator(op: str) -> tuple[bool, str]:
    if op.startswith("not"):
        return True, op[3:]
    return False, op


def parse_filter_form_html(
    html_text: str,
    *,
    default_name: str = "rule",
) -> RoundcubeRule:
    """Parse Roundcube ``filteredit`` HTML into a ``RoundcubeRule``."""
    soup = BeautifulSoup(html_text, "html.parser")
    form = soup.find("form", attrs={"name": "filterform"}) or soup.find(
        "form", attrs={"id": "filterform"}
    )
    scope: Tag = form if isinstance(form, Tag) else soup

    name_input = scope.find("input", attrs={"name": "_name"})
    rule_name = (
        str(name_input.get("value") or default_name)
        if isinstance(name_input, Tag)
        else default_name
    )

    enabled_cb = scope.find("input", attrs={"name": "_enabled"})
    enabled = (
        isinstance(enabled_cb, Tag) and enabled_cb.get("checked") is not None
    )

    join: Literal["allof", "anyof", "any"] = "anyof"
    join_select = scope.find("select", attrs={"name": "_join"})
    if isinstance(join_select, Tag):
        val = _selected_value(join_select)
        if val in ("allof", "anyof", "any"):
            join = val  # type: ignore[assignment]
    else:
        for radio in scope.find_all("input", attrs={"name": "_join"}):
            if isinstance(radio, Tag) and radio.get("checked") is not None:
                val = str(radio.get("value") or "")
                if val in ("allof", "anyof", "any"):
                    join = val  # type: ignore[assignment]
                    break

    # Index all form controls by (base_name, index)
    scalars: dict[tuple[str, int], str] = {}
    lists: dict[tuple[str, int], list[str]] = {}

    for tag in scope.find_all(["input", "select", "textarea"]):
        if not isinstance(tag, Tag):
            continue
        raw_name = tag.get("name")
        if not isinstance(raw_name, str):
            continue
        m = _INDEXED_NAME_RE.match(raw_name)
        if not m:
            continue
        base = m.group(1)
        idx = int(m.group(2))

        if tag.name == "select":
            scalars[(base, idx)] = _selected_value(tag)
        elif tag.name == "textarea":
            if tag.get("data-type") == "list":
                lists[(base, idx)] = list(_list_textarea_values(tag))
            else:
                scalars[(base, idx)] = tag.get_text()
        elif tag.name == "input":
            itype = str(tag.get("type") or "text").lower()
            if itype == "checkbox":
                if tag.get("checked") is not None:
                    val = str(tag.get("value") or "1")
                    if raw_name.endswith("[]"):
                        lists.setdefault((base, idx), []).append(val)
                    else:
                        scalars[(base, idx)] = val
            else:
                scalars[(base, idx)] = str(tag.get("value") or "")

    test_indices = sorted({idx for (base, idx) in scalars if base == "_header"})
    tests: list[RuleTest] = []
    if join != "any":
        for idx in test_indices:
            tests.append(_decode_test(idx, scalars, lists))

    action_indices = sorted(
        {idx for (base, idx) in scalars if base == "_action_type"}
    )
    actions = tuple(
        _decode_action(idx, scalars, lists) for idx in action_indices
    )

    return RoundcubeRule(
        name=rule_name,
        enabled=enabled,
        join=join,
        tests=tuple(tests),
        actions=actions,
    )


def _decode_test(
    idx: int,
    scalars: dict[tuple[str, int], str],
    lists: dict[tuple[str, int], list[str]],
) -> RuleTest:
    hdr_sel = scalars.get(("_header", idx), "")
    op_raw = scalars.get(("_rule_op", idx), "is")
    not_flag, match_type = _split_not_operator(op_raw)
    comp = scalars.get(("_rule_comp", idx), "")
    targets = tuple(lists.get(("_rule_target", idx), []))

    if hdr_sel == "size":
        direction_raw = scalars.get(("_rule_size_op", idx), "over")
        direction: Literal["over", "under"] = (
            "under" if direction_raw == "under" else "over"
        )
        unit_raw = scalars.get(("_rule_size_item", idx), "")
        unit: Literal["", "K", "M", "G"] = (
            unit_raw if unit_raw in ("", "K", "M", "G") else ""  # type: ignore[assignment]
        )
        val_str = scalars.get(("_rule_size_target", idx), "0")
        return SizeTest(
            direction=direction,
            size_value=int(val_str) if val_str.isdigit() else 0,
            unit=unit,
        )

    if hdr_sel == "spamtest":
        return SpamtestTest(
            op=scalars.get(("_rule_spamtest_op", idx), ""),
            target=scalars.get(("_rule_spamtest_target", idx), "0"),
        )

    if hdr_sel == "message":
        msg_op = scalars.get(("_rule_message", idx), "duplicate")
        return DuplicateTest(
            not_flag=msg_op.startswith("not"),
            handle=scalars.get(("_rule_duplicate_handle", idx), ""),
            header=scalars.get(("_rule_duplicate_header", idx), ""),
            uniqueid=scalars.get(("_rule_duplicate_uniqueid", idx), ""),
            seconds=scalars.get(("_rule_duplicate_seconds", idx), ""),
            last=("_rule_duplicate_last", idx) in scalars,
        )

    if hdr_sel == "body":
        trans_raw = scalars.get(("_rule_trans", idx), "text")
        trans: Literal["text", "raw", "content"] = (
            trans_raw  # type: ignore[assignment]
            if trans_raw in ("text", "raw", "content")
            else "text"
        )
        ctypes_raw = scalars.get(("_rule_trans_type", idx), "")
        ctypes = (
            tuple(c.strip() for c in ctypes_raw.split(",") if c.strip())
            if trans == "content" and ctypes_raw
            else ()
        )
        return BodyTest(
            patterns=targets,
            transform=trans,
            content_types=ctypes,
            match_type=match_type or "is",
            comparator=comp,
            not_flag=not_flag,
        )

    if hdr_sel in ("date", "currentdate"):
        idx_raw = scalars.get(("_rule_index", idx), "")
        return DateTest(
            is_currentdate=(hdr_sel == "currentdate"),
            header=scalars.get(("_rule_date_header", idx), "Date"),
            part=scalars.get(("_rule_date_part", idx), "date"),
            patterns=targets,
            match_type=match_type or "is",
            comparator=comp,
            not_flag=not_flag,
            index=int(idx_raw) if idx_raw.isdigit() else None,
            index_last=("_rule_index_last", idx) in scalars,
        )

    if hdr_sel == "string":
        sources = tuple(lists.get(("_custom_var", idx), []))
        return StringTest(
            sources=sources,
            patterns=targets,
            match_type=match_type or "is",
            comparator=comp,
            not_flag=not_flag,
        )

    headers = (
        tuple(lists.get(("_custom_header", idx), []))
        if hdr_sel == "..."
        else (hdr_sel,)
    )
    mime_part = scalars.get(("_rule_mime_part", idx), "")
    mime_type = scalars.get(("_rule_mime_type", idx), "")
    mime_param = tuple(lists.get(("_rule_mime_param", idx), []))

    if match_type == "exists":
        return ExistsTest(
            headers=headers,
            not_flag=not_flag,
            mime_part=mime_part,
            mime_type=mime_type,
            mime_param=mime_param,
        )

    idx_raw = scalars.get(("_rule_index", idx), "")
    mod = scalars.get(("_rule_mod", idx), "")
    if mod in ("address", "envelope"):
        return AddressTest(
            kind=mod,  # type: ignore[arg-type]
            headers=headers,
            patterns=targets,
            address_part=scalars.get(("_rule_mod_type", idx), "all") or "all",
            match_type=match_type or "is",
            comparator=comp,
            not_flag=not_flag,
            index=int(idx_raw) if idx_raw.isdigit() else None,
            index_last=("_rule_index_last", idx) in scalars,
            mime_part=mime_part,
            mime_type=mime_type,
            mime_param=mime_param,
        )

    return HeaderTest(
        headers=headers,
        patterns=targets,
        match_type=match_type or "is",
        comparator=comp,
        not_flag=not_flag,
        index=int(idx_raw) if idx_raw.isdigit() else None,
        index_last=("_rule_index_last", idx) in scalars,
        mime_part=mime_part,
        mime_type=mime_type,
        mime_param=mime_param,
    )


def _decode_action(
    idx: int,
    scalars: dict[tuple[str, int], str],
    lists: dict[tuple[str, int], list[str]],
) -> RuleAction:
    atype = scalars.get(("_action_type", idx), "keep")

    if atype in ("fileinto", "fileinto_copy"):
        raw_mbox = scalars.get(("_action_mailbox", idx), "INBOX")
        try:
            mbox = decode_utf7_imap(raw_mbox)
        except ValueError:
            mbox = raw_mbox
        return FileintoAction(mailbox=mbox, copy=(atype == "fileinto_copy"))

    if atype in ("redirect", "redirect_copy"):
        local_or_email = scalars.get(("_action_target", idx), "")
        domain = scalars.get(("_action_target_domain", idx), "")
        addr = f"{local_or_email}@{domain}" if domain else local_or_email
        return RedirectAction(address=addr, copy=(atype == "redirect_copy"))

    if atype in ("reject", "ereject"):
        return RejectAction(
            reason=scalars.get(("_action_target_area", idx), ""),
            is_ereject=(atype == "ereject"),
        )

    if atype in ("keep", "discard", "stop"):
        return SimpleAction(kind=atype)  # type: ignore[arg-type]

    if atype in ("setflag", "addflag", "removeflag"):
        flags = tuple(lists.get(("_action_flags", idx), []))
        return FlagAction(
            kind=atype,  # type: ignore[arg-type]
            flags=flags,
        )

    if atype == "addheader":
        return AddheaderAction(
            name=scalars.get(("_action_addheader_name", idx), ""),
            value=scalars.get(("_action_addheader_value", idx), ""),
            last=(scalars.get(("_action_addheader_pos", idx), "") == "last"),
        )

    if atype == "deleteheader":
        return DeleteheaderAction(
            name=scalars.get(("_action_delheader_name", idx), ""),
            patterns=tuple(lists.get(("_action_delheader_value", idx), [])),
            match_type=scalars.get(("_action_delheader_op", idx), "is") or "is",
            comparator=scalars.get(("_action_delheader_comp", idx), ""),
            index=scalars.get(("_action_delheader_index", idx), ""),
            last=(scalars.get(("_action_delheader_pos", idx), "") == "last"),
        )

    if atype == "vacation":
        itype = scalars.get(("_action_interval_type", idx), "days")
        return VacationAction(
            reason=scalars.get(("_action_reason", idx), ""),
            subject=scalars.get(("_action_subject", idx), ""),
            from_addr=scalars.get(("_action_from", idx), ""),
            addresses=tuple(lists.get(("_action_addresses", idx), [])),
            interval=scalars.get(("_action_interval", idx), ""),
            interval_type="seconds" if itype == "seconds" else "days",
        )

    if atype == "set":
        return SetAction(
            name=scalars.get(("_action_varname", idx), ""),
            value=scalars.get(("_action_varvalue", idx), ""),
            modifiers=tuple(lists.get(("_action_varmods", idx), [])),
        )

    if atype == "notify":
        return NotifyAction(
            method=scalars.get(("_action_notifymethod", idx), "mailto"),
            target=scalars.get(("_action_notifytarget", idx), ""),
            message=scalars.get(("_action_notifymessage", idx), ""),
            from_addr=scalars.get(("_action_notifyfrom", idx), ""),
            importance=scalars.get(("_action_notifyimportance", idx), "2")
            or "2",
            options=tuple(lists.get(("_action_notifyoption", idx), [])),
        )

    return SimpleAction(kind="keep")
