"""Encode ``RoundcubeRule`` objects into Roundcube filter-save POST payloads."""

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
    VacationAction,
)
from roundcube_managesieve_bridge.sieve.utf7_imap import encode_utf7_imap


def _encode_test(
    idx: int, test: RuleTest, pairs: list[tuple[str, str]]
) -> None:
    if isinstance(test, HeaderTest):
        pairs.append((f"_header[{idx}]", "..."))
        for hdr in test.headers:
            pairs.append((f"_custom_header[{idx}][]", hdr))
        op = ("not" if test.not_flag else "") + test.match_type
        pairs.append((f"_rule_op[{idx}]", op))
        for pat in test.patterns:
            pairs.append((f"_rule_target[{idx}][]", pat))
        pairs.append((f"_rule_comp[{idx}]", test.comparator))
        pairs.append((f"_rule_mod[{idx}]", ""))
        pairs.append((f"_rule_mod_type[{idx}]", "all"))
        if test.index is not None:
            pairs.append((f"_rule_index[{idx}]", str(test.index)))
            if test.index_last:
                pairs.append((f"_rule_index_last[{idx}]", "1"))
        if test.mime_part:
            pairs.append((f"_rule_mime_part[{idx}]", test.mime_part))
        if test.mime_type:
            pairs.append((f"_rule_mime_type[{idx}]", test.mime_type))
            if test.mime_type == "param":
                for p in test.mime_param:
                    pairs.append((f"_rule_mime_param[{idx}][]", p))
        return

    if isinstance(test, AddressTest):
        pairs.append((f"_header[{idx}]", "..."))
        for hdr in test.headers:
            pairs.append((f"_custom_header[{idx}][]", hdr))
        op = ("not" if test.not_flag else "") + test.match_type
        pairs.append((f"_rule_op[{idx}]", op))
        for pat in test.patterns:
            pairs.append((f"_rule_target[{idx}][]", pat))
        pairs.append((f"_rule_comp[{idx}]", test.comparator))
        pairs.append((f"_rule_mod[{idx}]", test.kind))
        pairs.append((f"_rule_mod_type[{idx}]", test.address_part))
        if test.index is not None:
            pairs.append((f"_rule_index[{idx}]", str(test.index)))
            if test.index_last:
                pairs.append((f"_rule_index_last[{idx}]", "1"))
        return

    if isinstance(test, ExistsTest):
        pairs.append((f"_header[{idx}]", "..."))
        for hdr in test.headers:
            pairs.append((f"_custom_header[{idx}][]", hdr))
        pairs.append(
            (f"_rule_op[{idx}]", "notexists" if test.not_flag else "exists")
        )
        pairs.append((f"_rule_comp[{idx}]", ""))
        pairs.append((f"_rule_mod[{idx}]", ""))
        if test.mime_part:
            pairs.append((f"_rule_mime_part[{idx}]", test.mime_part))
        if test.mime_type:
            pairs.append((f"_rule_mime_type[{idx}]", test.mime_type))
            if test.mime_type == "param":
                for p in test.mime_param:
                    pairs.append((f"_rule_mime_param[{idx}][]", p))
        return

    if isinstance(test, SizeTest):
        pairs.append((f"_header[{idx}]", "size"))
        pairs.append((f"_rule_op[{idx}]", "is"))
        pairs.append((f"_rule_comp[{idx}]", ""))
        pairs.append((f"_rule_size_op[{idx}]", test.direction))
        pairs.append((f"_rule_size_item[{idx}]", test.unit))
        pairs.append((f"_rule_size_target[{idx}]", str(test.size_value)))
        return

    if isinstance(test, BodyTest):
        pairs.append((f"_header[{idx}]", "body"))
        op = ("not" if test.not_flag else "") + test.match_type
        pairs.append((f"_rule_op[{idx}]", op))
        for pat in test.patterns:
            pairs.append((f"_rule_target[{idx}][]", pat))
        pairs.append((f"_rule_comp[{idx}]", test.comparator))
        pairs.append((f"_rule_trans[{idx}]", test.transform))
        if test.transform == "content":
            pairs.append(
                (f"_rule_trans_type[{idx}]", ",".join(test.content_types))
            )
        return

    if isinstance(test, DateTest):
        pairs.append(
            (
                f"_header[{idx}]",
                "currentdate" if test.is_currentdate else "date",
            )
        )
        op = ("not" if test.not_flag else "") + test.match_type
        pairs.append((f"_rule_op[{idx}]", op))
        for pat in test.patterns:
            pairs.append((f"_rule_target[{idx}][]", pat))
        pairs.append((f"_rule_comp[{idx}]", test.comparator))
        pairs.append((f"_rule_date_part[{idx}]", test.part))
        if not test.is_currentdate:
            pairs.append((f"_rule_date_header[{idx}]", test.header))
            if test.index is not None:
                pairs.append((f"_rule_index[{idx}]", str(test.index)))
                if test.index_last:
                    pairs.append((f"_rule_index_last[{idx}]", "1"))
        pairs.append((f"_rule_mod[{idx}]", ""))
        return

    if isinstance(test, StringTest):
        pairs.append((f"_header[{idx}]", "string"))
        for src in test.sources:
            pairs.append((f"_custom_var[{idx}][]", src))
        op = ("not" if test.not_flag else "") + test.match_type
        pairs.append((f"_rule_op[{idx}]", op))
        for pat in test.patterns:
            pairs.append((f"_rule_target[{idx}][]", pat))
        pairs.append((f"_rule_comp[{idx}]", test.comparator))
        return

    if isinstance(test, SpamtestTest):
        pairs.append((f"_header[{idx}]", "spamtest"))
        pairs.append((f"_rule_op[{idx}]", "is"))
        pairs.append((f"_rule_comp[{idx}]", ""))
        pairs.append((f"_rule_spamtest_op[{idx}]", test.op))
        pairs.append((f"_rule_spamtest_target[{idx}]", test.target))
        return

    if isinstance(test, DuplicateTest):
        pairs.append((f"_header[{idx}]", "message"))
        pairs.append((f"_rule_op[{idx}]", "is"))
        pairs.append((f"_rule_comp[{idx}]", ""))
        pairs.append(
            (
                f"_rule_message[{idx}]",
                "notduplicate" if test.not_flag else "duplicate",
            )
        )
        pairs.append((f"_rule_duplicate_handle[{idx}]", test.handle))
        pairs.append((f"_rule_duplicate_header[{idx}]", test.header))
        pairs.append((f"_rule_duplicate_uniqueid[{idx}]", test.uniqueid))
        pairs.append((f"_rule_duplicate_seconds[{idx}]", test.seconds))
        if test.last:
            pairs.append((f"_rule_duplicate_last[{idx}]", "1"))


def _encode_action(
    idx: int,
    action: RuleAction,
    pairs: list[tuple[str, str]],
    redirect_domains: Sequence[str],
) -> None:
    if isinstance(action, FileintoAction):
        atype = "fileinto_copy" if action.copy else "fileinto"
        pairs.append((f"_action_type[{idx}]", atype))
        pairs.append(
            (f"_action_mailbox[{idx}]", encode_utf7_imap(action.mailbox))
        )
        return

    if isinstance(action, RedirectAction):
        atype = "redirect_copy" if action.copy else "redirect"
        pairs.append((f"_action_type[{idx}]", atype))
        if redirect_domains and "@" in action.address:
            local, domain = action.address.rsplit("@", 1)
            pairs.append((f"_action_target[{idx}]", local))
            pairs.append((f"_action_target_domain[{idx}]", domain))
        else:
            pairs.append((f"_action_target[{idx}]", action.address))
        return

    if isinstance(action, RejectAction):
        atype = "ereject" if action.is_ereject else "reject"
        pairs.append((f"_action_type[{idx}]", atype))
        pairs.append((f"_action_target_area[{idx}]", action.reason))
        return

    if isinstance(action, SimpleAction):
        pairs.append((f"_action_type[{idx}]", action.kind))
        return

    if isinstance(action, FlagAction):
        pairs.append((f"_action_type[{idx}]", action.kind))
        for flag in action.flags:
            pairs.append((f"_action_flags[{idx}][]", flag))
        return

    if isinstance(action, AddheaderAction):
        pairs.append((f"_action_type[{idx}]", "addheader"))
        pairs.append((f"_action_addheader_name[{idx}]", action.name))
        pairs.append((f"_action_addheader_value[{idx}]", action.value))
        pairs.append(
            (f"_action_addheader_pos[{idx}]", "last" if action.last else "")
        )
        return

    if isinstance(action, DeleteheaderAction):
        pairs.append((f"_action_type[{idx}]", "deleteheader"))
        pairs.append((f"_action_delheader_name[{idx}]", action.name))
        for pat in action.patterns:
            pairs.append((f"_action_delheader_value[{idx}][]", pat))
        pairs.append((f"_action_delheader_op[{idx}]", action.match_type))
        pairs.append((f"_action_delheader_comp[{idx}]", action.comparator))
        pairs.append((f"_action_delheader_index[{idx}]", action.index))
        pairs.append(
            (f"_action_delheader_pos[{idx}]", "last" if action.last else "")
        )
        return

    if isinstance(action, VacationAction):
        pairs.append((f"_action_type[{idx}]", "vacation"))
        pairs.append((f"_action_reason[{idx}]", action.reason))
        pairs.append((f"_action_subject[{idx}]", action.subject))
        pairs.append((f"_action_from[{idx}]", action.from_addr))
        for addr in action.addresses:
            pairs.append((f"_action_addresses[{idx}][]", addr))
        pairs.append((f"_action_interval[{idx}]", action.interval))
        pairs.append((f"_action_interval_type[{idx}]", action.interval_type))
        return

    if isinstance(action, SetAction):
        pairs.append((f"_action_type[{idx}]", "set"))
        pairs.append((f"_action_varname[{idx}]", action.name))
        pairs.append((f"_action_varvalue[{idx}]", action.value))
        for mod in action.modifiers:
            pairs.append((f"_action_varmods[{idx}][]", mod))
        return

    if isinstance(action, NotifyAction):
        pairs.append((f"_action_type[{idx}]", "notify"))
        pairs.append((f"_action_notifymethod[{idx}]", action.method))
        pairs.append((f"_action_notifytarget[{idx}]", action.target))
        pairs.append((f"_action_notifymessage[{idx}]", action.message))
        pairs.append((f"_action_notifyfrom[{idx}]", action.from_addr))
        pairs.append((f"_action_notifyimportance[{idx}]", action.importance))
        for opt in action.options:
            pairs.append((f"_action_notifyoption[{idx}][]", opt))


def encode_rule_form(
    script_name: str,
    rule: RoundcubeRule,
    *,
    fid: int | None = None,
    redirect_domains: Sequence[str] = (),
) -> list[tuple[str, str]]:
    """Encode *rule* into Roundcube ``plugin.managesieve-save`` form pairs."""
    pairs: list[tuple[str, str]] = [
        ("_set", script_name),
        ("_fid", "" if fid is None else str(fid)),
        ("_name", rule.name),
        ("_join", rule.join),
    ]
    if rule.enabled:
        pairs.append(("_enabled", "1"))

    if rule.join != "any":
        for idx, test in enumerate(rule.tests):
            _encode_test(idx, test, pairs)

    for idx, action in enumerate(rule.actions):
        _encode_action(idx, action, pairs, redirect_domains)

    return pairs
