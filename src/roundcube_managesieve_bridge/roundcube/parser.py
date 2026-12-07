"""Stateless HTML, inline-JS, and JSON parsers for Roundcube 1.4-1.7."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from bs4 import BeautifulSoup, Tag

from roundcube_managesieve_bridge.roundcube.errors import RoundcubeParseError
from roundcube_managesieve_bridge.roundcube.models import (
    FormCapabilities,
    JsonActionResponse,
    LoginPageData,
    RoundcubeEnv,
    RuleSummary,
    ScriptSet,
    SieveDiagnostic,
)

_LOGGER = logging.getLogger(__name__)

_DISPLAY_MSG_RE = re.compile(
    r'this\.display_message\(\s*("(?:\\.|[^"\\])*")\s*,\s*'
    r'"([^"]*)"',
)


def _parse_sieve_errors(raw_errors: Any) -> list[SieveDiagnostic]:
    if not isinstance(raw_errors, list):
        return []
    diagnostics: list[SieveDiagnostic] = []
    for item in raw_errors:
        if not isinstance(item, dict):
            continue
        raw_line = item.get("line")
        line_num: int | None = None
        if raw_line is not None and str(raw_line).strip().isdigit():
            line_num = int(str(raw_line).strip())
        msg = str(item.get("msg", "")).strip()
        if msg:
            diagnostics.append(SieveDiagnostic(line=line_num, message=msg))
    return diagnostics


def _env_from_dict(data: dict[str, Any], target: RoundcubeEnv) -> None:
    if "request_token" in data and data["request_token"] is not None:
        target.request_token = str(data["request_token"])
    raw_sets = data.get("filtersets")
    if isinstance(raw_sets, dict):
        target.filtersets = {str(k): str(v) for k, v in raw_sets.items()}
    elif isinstance(raw_sets, list) and not raw_sets:
        target.filtersets = {}
    if "currentset" in data:
        val = data["currentset"]
        target.currentset = str(val) if val is not None else None
    if "raw_sieve_editor" in data:
        target.raw_sieve_editor = bool(data["raw_sieve_editor"])
    raw_disabled = data.get("managesieve_disabled_actions")
    if isinstance(raw_disabled, list):
        target.disabled_actions = frozenset(str(x) for x in raw_disabled)
    elif isinstance(raw_disabled, dict):
        target.disabled_actions = frozenset(str(k) for k in raw_disabled)
    if "managesieve_no_set_list" in data:
        target.no_set_list = bool(data["managesieve_no_set_list"])
    if "filterconnerror" in data:
        target.filter_conn_error = bool(data["filterconnerror"])
    if "sieve_errors" in data:
        target.sieve_errors = _parse_sieve_errors(data["sieve_errors"])


def extract_rcmail_env(html_text: str) -> RoundcubeEnv:
    """Extract and merge all ``rcmail.set_env({...})`` objects from HTML."""
    env = RoundcubeEnv()
    decoder = json.JSONDecoder()
    marker = "rcmail.set_env("
    pos = 0
    while True:
        idx = html_text.find(marker, pos)
        if idx == -1:
            break
        start = idx + len(marker)
        while start < len(html_text) and html_text[start].isspace():
            start += 1
        if start < len(html_text) and html_text[start] == "{":
            try:
                obj, end = decoder.raw_decode(html_text, start)
            except json.JSONDecodeError:
                pos = start + 1
                continue
            if isinstance(obj, dict):
                _env_from_dict(obj, env)
            pos = end
        else:
            pos = start + 1
    return env


def is_login_form_page(html_text: str) -> bool:
    """Return True if *html_text* contains Roundcube's login form inputs."""
    soup = BeautifulSoup(html_text, "html.parser")
    has_user = soup.find("input", attrs={"name": "_user"}) is not None
    has_pass = soup.find("input", attrs={"name": "_pass"}) is not None
    return has_user and has_pass


def parse_login_page(html_text: str) -> LoginPageData:
    """Extract CSRF ``_token`` and optional hidden ``_host`` from login HTML."""
    soup = BeautifulSoup(html_text, "html.parser")
    token: str | None = None
    token_input = soup.find("input", attrs={"name": "_token"})
    if isinstance(token_input, Tag):
        raw_val = token_input.get("value")
        if isinstance(raw_val, str) and raw_val:
            token = raw_val

    if token is None:
        env = extract_rcmail_env(html_text)
        token = env.request_token

    if not token:
        raise RoundcubeParseError("Missing _token on Roundcube login page.")

    host: str | None = None
    host_input = soup.find("input", attrs={"name": "_host", "type": "hidden"})
    if isinstance(host_input, Tag):
        raw_host = host_input.get("value")
        if isinstance(raw_host, str) and raw_host:
            host = raw_host

    return LoginPageData(token=token, host=host)


def parse_filter_sets(html_text: str) -> tuple[RoundcubeEnv, list[ScriptSet]]:
    """Parse ``RoundcubeEnv`` and the list of ``ScriptSet`` entries."""
    env = extract_rcmail_env(html_text)
    if env.no_set_list:
        if env.currentset:
            return env, [ScriptSet(name=env.currentset, active=True)]
        return env, []

    soup = BeautifulSoup(html_text, "html.parser")
    table = soup.find("table", attrs={"id": "filtersetslist"})
    if not isinstance(table, Tag):
        if env.filtersets:
            sets = [
                ScriptSet(name=name, active=(name == env.currentset))
                for name in env.filtersets.values()
            ]
            return env, sets
        return env, []

    result: list[ScriptSet] = []
    seen_active = False
    for row in table.find_all("tr"):
        if not isinstance(row, Tag):
            continue
        row_id = str(row.get("id") or "")
        name: str | None = None
        if row_id.startswith("rcmrow"):
            key = row_id[6:]
            if key in env.filtersets:
                name = env.filtersets[key]
        if name is None:
            name_cell = row.find("td", class_="name") or row.find("td")
            if isinstance(name_cell, Tag):
                name = name_cell.get_text(strip=True)
        if not name:
            continue

        raw_classes = row.get("class")
        classes = (
            [str(c) for c in raw_classes]
            if isinstance(raw_classes, list)
            else []
        )
        is_active = "disabled" not in classes
        if is_active:
            if seen_active:
                _LOGGER.debug(
                    "Multiple active filter sets detected; "
                    "treating %r as inactive per RFC 5804.",
                    name,
                )
                is_active = False
            else:
                seen_active = True
        result.append(ScriptSet(name=name, active=is_active))
    return env, result


def parse_raw_script_textarea(html_text: str) -> str:
    """Extract Sieve script text from ``<textarea id="rawfiltersettxt">``."""
    soup = BeautifulSoup(html_text, "html.parser")
    textarea = soup.find(
        "textarea", attrs={"id": "rawfiltersettxt"}
    ) or soup.find("textarea", attrs={"name": "rawsetcontent"})
    if not isinstance(textarea, Tag):
        raise RoundcubeParseError(
            "Missing rawfiltersettxt textarea in Roundcube response."
        )
    text = textarea.get_text()
    if text and not text.endswith("\n"):
        text += "\n"
    return text


def parse_json_response(payload: str | bytes) -> JsonActionResponse:
    """Parse a Roundcube ``_remote=1`` JSON response."""
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise RoundcubeParseError(
            f"Invalid JSON from Roundcube: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise RoundcubeParseError("Roundcube JSON response must be an object.")

    env = RoundcubeEnv()
    raw_env = data.get("env")
    if isinstance(raw_env, dict):
        _env_from_dict(raw_env, env)

    exec_js = str(data.get("exec") or "")
    action = str(data["action"]) if data.get("action") is not None else None

    is_session_expired = "this.session_error(" in exec_js or (
        "this.redirect(" in exec_js and "_task=login" in exec_js
    )

    display_messages: list[tuple[str, str]] = []
    for match in _DISPLAY_MSG_RE.finditer(exec_js):
        try:
            msg_text = str(json.loads(match.group(1)))
        except json.JSONDecodeError:
            msg_text = match.group(1)
        level = match.group(2)
        display_messages.append((msg_text, level))

    return JsonActionResponse(
        action=action,
        env=env,
        exec_js=exec_js,
        is_session_expired=is_session_expired,
        display_messages=display_messages,
    )


def parse_sieve_extensions(html_text: str) -> set[str]:
    """Infer supported Sieve extensions from Roundcube's filter editor HTML."""
    soup = BeautifulSoup(html_text, "html.parser")
    extensions: set[str] = set()

    option_values = {
        str(opt.get("value"))
        for opt in soup.find_all("option")
        if isinstance(opt, Tag) and opt.get("value") is not None
    }

    direct_option_map: dict[str, str] = {
        "fileinto": "fileinto",
        "reject": "reject",
        "ereject": "ereject",
        "vacation": "vacation",
        "setflag": "imap4flags",
        "addheader": "editheader",
        "set": "variables",
        "body": "body",
        "date": "date",
        "message": "duplicate",
        "spamtest": "spamtest",
        "count-gt": "relational",
        "regex": "regex",
        "envelope": "envelope",
        "user": "subaddress",
        "i;ascii-numeric": "comparator-i;ascii-numeric",
    }
    for opt_val, ext_name in direct_option_map.items():
        if opt_val in option_values:
            extensions.add(ext_name)

    if "fileinto_copy" in option_values or "redirect_copy" in option_values:
        extensions.add("copy")

    if "notify" in option_values:
        if soup.find(attrs={"id": "action_notifyfrom0"}) is not None:
            extensions.add("enotify")
        else:
            extensions.add("notify")

    if (
        soup.find("select", attrs={"name": "_action_interval_type[0]"})
        is not None
    ):
        extensions.add("vacation-seconds")
    if soup.find("div", attrs={"id": "rule_mime0"}) is not None:
        extensions.add("mime")
    if soup.find("div", attrs={"id": "rule_index_div0"}) is not None:
        extensions.add("index")

    return extensions


def parse_form_capabilities(html_text: str) -> FormCapabilities:
    """Extract extensions, redirect domains, and notify methods from HTML."""
    extensions = frozenset(parse_sieve_extensions(html_text))
    soup = BeautifulSoup(html_text, "html.parser")

    redirect_domains: list[str] = []
    domain_select = soup.find(
        "select", attrs={"name": "_action_target_domain[0]"}
    )
    if isinstance(domain_select, Tag):
        for opt in domain_select.find_all("option"):
            if isinstance(opt, Tag) and opt.get("value") is not None:
                val = str(opt["value"]).strip()
                if val:
                    redirect_domains.append(val)

    notify_methods: list[str] = []
    notify_select = soup.find(
        "select", attrs={"name": "_action_notifymethod[0]"}
    )
    if isinstance(notify_select, Tag):
        for opt in notify_select.find_all("option"):
            if isinstance(opt, Tag) and opt.get("value") is not None:
                val = str(opt["value"]).strip().lower()
                if val:
                    notify_methods.append(val)

    return FormCapabilities(
        extensions=extensions,
        redirect_domains=tuple(redirect_domains),
        notify_methods=tuple(notify_methods) if notify_methods else ("mailto",),
    )


def parse_rule_list_from_exec(exec_js: str) -> list[RuleSummary]:
    """Extract rule list from ``managesieve_updatelist("list", ...)`` JS."""
    marker = 'managesieve_updatelist("list",'
    idx = exec_js.find(marker)
    if idx == -1:
        marker_sq = "managesieve_updatelist('list',"
        idx = exec_js.find(marker_sq)
        if idx == -1:
            return []
        start = idx + len(marker_sq)
    else:
        start = idx + len(marker)

    while start < len(exec_js) and exec_js[start].isspace():
        start += 1
    if start >= len(exec_js) or exec_js[start] != "{":
        return []

    try:
        payload, _ = json.JSONDecoder().raw_decode(exec_js, start)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    raw_list = payload.get("list")
    if not isinstance(raw_list, list):
        return []

    rules: list[RuleSummary] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        raw_id = item.get("id")
        if raw_id is None:
            continue
        try:
            fid = int(raw_id)
        except (TypeError, ValueError):
            continue
        name = str(item.get("name") or f"#{fid + 1}")
        cls = str(item.get("class") or "")
        rules.append(
            RuleSummary(fid=fid, name=name, disabled=("disabled" in cls))
        )
    return rules
