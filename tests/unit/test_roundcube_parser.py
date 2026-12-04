"""Unit tests for Roundcube HTML, inline-JS, and JSON parsers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from roundcube_managesieve_bridge.roundcube.errors import RoundcubeParseError
from roundcube_managesieve_bridge.roundcube.models import ScriptSet
from roundcube_managesieve_bridge.roundcube.parser import (
    is_login_form_page,
    parse_filter_sets,
    parse_json_response,
    parse_login_page,
    parse_raw_script_textarea,
    parse_sieve_extensions,
)

HTML_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "html"


def _read_fixture(name: str) -> str:
    return (HTML_DIR / name).read_text(encoding="utf-8")


def test_parse_login_elastic_and_larry() -> None:
    elastic = _read_fixture("login_elastic.html")
    assert is_login_form_page(elastic) is True
    data_e = parse_login_page(elastic)
    assert data_e.token == "elastic-login-token-123"
    assert data_e.host == "imap.example.test"

    larry = _read_fixture("login_larry.html")
    assert is_login_form_page(larry) is True
    data_l = parse_login_page(larry)
    assert data_l.token == "larry-login-token-456"
    assert data_l.host is None

    with pytest.raises(RoundcubeParseError):
        parse_login_page("<html><body>No token</body></html>")


@pytest.mark.parametrize(
    ("fixture", "expected_token", "expected_sets", "raw_editor"),
    [
        (
            "managesieve_elastic.html",
            "req-tok-elastic-1",
            [
                ScriptSet("vacation", False),
                ScriptSet("managesieve", True),
            ],
            True,
        ),
        (
            "managesieve_larry.html",
            "req-tok-larry-2",
            [
                ScriptSet("default", True),
                ScriptSet("archive", False),
            ],
            True,
        ),
        (
            "managesieve_classic.html",
            "req-tok-classic-3",
            [
                ScriptSet("old", False),
                ScriptSet("main", True),
            ],
            False,
        ),
        (
            "managesieve_no_set_list.html",
            "req-tok-noset-4",
            [ScriptSet("managesieve", True)],
            True,
        ),
    ],
)
def test_parse_filter_sets_across_skins(
    fixture: str,
    expected_token: str,
    expected_sets: list[ScriptSet],
    raw_editor: bool,
) -> None:
    html_text = _read_fixture(fixture)
    assert is_login_form_page(html_text) is False
    env, sets = parse_filter_sets(html_text)
    assert env.request_token == expected_token
    assert env.raw_sieve_editor is raw_editor
    assert sets == expected_sets


def test_parse_raw_script_textarea() -> None:
    html_text = _read_fixture("seteditraw_elastic.html")
    body = parse_raw_script_textarea(html_text)
    assert body == (
        'require ["fileinto"];\n'
        'if header :contains "Subject" "Alert" {\n'
        '  fileinto "Alerts";\n'
        "}\n"
    )


def test_parse_json_response_errors_and_session_expiry() -> None:
    payload = json.dumps(
        {
            "action": "plugin.managesieve-saveraw",
            "env": {
                "sieve_errors": [{"line": "3", "msg": "unknown command 'foo'"}]
            },
            "exec": 'this.display_message("Unable to save filter.","error",0);',
        }
    )
    resp = parse_json_response(payload)
    assert resp.action == "plugin.managesieve-saveraw"
    assert resp.is_session_expired is False
    assert len(resp.env.sieve_errors) == 1
    assert resp.env.sieve_errors[0].format_line() == (
        "line 3: unknown command 'foo'"
    )
    assert resp.display_messages == [("Unable to save filter.", "error")]

    expired = parse_json_response(
        json.dumps({"action": "keep-alive", "exec": "this.session_error();"})
    )
    assert expired.is_session_expired is True


def test_parse_sieve_extensions() -> None:
    html_text = _read_fixture("filteredit_elastic.html")
    exts = parse_sieve_extensions(html_text)
    assert {
        "fileinto",
        "copy",
        "reject",
        "vacation",
        "vacation-seconds",
        "imap4flags",
        "editheader",
        "variables",
        "enotify",
        "body",
        "date",
        "duplicate",
        "spamtest",
        "relational",
        "regex",
        "envelope",
        "subaddress",
        "mime",
        "index",
        "comparator-i;ascii-numeric",
    }.issubset(exts)


def test_parser_edge_cases_kolab_multi_active_and_bad_json() -> None:
    kolab_html = (
        '<table id="filtersetslist"><tbody>'
        '<tr id="rcmrowS0"><td class="name">a</td></tr>'
        '<tr id="rcmrowS1"><td class="name">b</td></tr>'
        "</tbody></table>"
        '<script>rcmail.set_env({"filterconnerror":true});</script>'
    )
    env, sets = parse_filter_sets(kolab_html)
    assert env.filter_conn_error is True
    assert sets == [ScriptSet("a", True), ScriptSet("b", False)]

    with pytest.raises(RoundcubeParseError):
        parse_json_response("{not-json")
    with pytest.raises(RoundcubeParseError):
        parse_json_response("[]")
    with pytest.raises(RoundcubeParseError):
        parse_raw_script_textarea("<html><body>no textarea</body></html>")
