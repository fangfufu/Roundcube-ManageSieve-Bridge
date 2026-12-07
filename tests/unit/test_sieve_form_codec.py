"""Unit tests for form encoder, HTML form decoder, and Sieve serialiser."""

from __future__ import annotations

from roundcube_managesieve_bridge.roundcube.parser import (
    parse_form_capabilities,
    parse_rule_list_from_exec,
)
from roundcube_managesieve_bridge.sieve import (
    compile_sieve_to_rules,
    encode_rule_form,
    parse_filter_form_html,
    serialise_rules_to_sieve,
)
from roundcube_managesieve_bridge.sieve.ir import (
    FileintoAction,
    HeaderTest,
    RedirectAction,
    RoundcubeRule,
    SimpleAction,
)


def test_encode_rule_form_all_features() -> None:
    src = (
        'require ["fileinto", "copy", "imap4flags", "editheader", '
        '"vacation-seconds", "variables", "enotify", "body", "date", '
        '"index", "mime", "envelope", "subaddress", "relational", "regex", '
        '"duplicate", "spamtest", "comparator-i;ascii-numeric"];\n'
        "# rule:[Mega Rule]\n"
        "if allof (\n"
        '  header :mime :anychild :param "name" :index 1 :last :contains '
        '["Subject", "X-Tag"] ["foo", "bar"],\n'
        '  address :user :is "From" "alice",\n'
        '  exists "X-Exists",\n'
        "  size :over 10K,\n"
        '  body :content "text/plain" :regex "hi.*",\n'
        '  date :is "Date" "year" "2026",\n'
        '  currentdate :is "hour" "12",\n'
        '  string :is "${a}" "b",\n'
        '  spamtest :value "ge" "5",\n'
        "  duplicate :seconds 30 :last\n"
        ") {\n"
        '  fileinto "Büro & Co";\n'
        '  redirect "fwd@allowed.test";\n'
        '  addflag ["\\\\Seen"];\n'
        '  addheader :last "X-A" "1";\n'
        '  deleteheader :index 1 :last :is "X-B" "2";\n'
        '  vacation :seconds 600 :subject "S" :from "me@allowed.test" '
        ':addresses ["me@allowed.test"] "Away";\n'
        '  set :lower "v" "VAL";\n'
        '  notify :importance "1" :message "M" "mailto:u@allowed.test";\n'
        "}\n"
    )
    rules = compile_sieve_to_rules(src)
    assert len(rules) == 1
    pairs = encode_rule_form(
        "main",
        rules[0],
        fid=3,
        redirect_domains=("allowed.test",),
    )
    as_dict: dict[str, list[str]] = {}
    for k, v in pairs:
        as_dict.setdefault(k, []).append(v)

    assert as_dict["_set"] == ["main"]
    assert as_dict["_fid"] == ["3"]
    assert as_dict["_name"] == ["Mega Rule"]
    assert as_dict["_join"] == ["allof"]
    assert as_dict["_enabled"] == ["1"]
    assert as_dict["_custom_header[0][]"] == ["Subject", "X-Tag"]
    assert as_dict["_rule_target[0][]"] == ["foo", "bar"]
    assert as_dict["_rule_mime_param[0][]"] == ["name"]
    assert as_dict["_action_mailbox[0]"] == ["B&APw-ro &- Co"]
    assert as_dict["_action_target[1]"] == ["fwd"]
    assert as_dict["_action_target_domain[1]"] == ["allowed.test"]
    assert as_dict["_action_flags[2][]"] == ["\\Seen"]
    assert as_dict["_action_varmods[6][]"] == ["lower"]


def test_parse_filter_form_html_elastic_and_larry() -> None:
    elastic_html = """
    <form name="filterform">
      <input type="text" name="_name" value="Work Mail" />
      <input type="checkbox" name="_enabled" value="1" checked="checked" />
      <select name="_join">
        <option value="allof" selected="selected">all</option>
        <option value="anyof">any</option>
        <option value="any">all msgs</option>
      </select>
      <select name="_header[0]">
        <option value="subject" selected="selected">Subject</option>
        <option value="...">...</option>
      </select>
      <select name="_rule_op[0]">
        <option value="contains" selected="selected">contains</option>
      </select>
      <textarea data-type="list" name="_rule_target[0]">Invoice
Receipt</textarea>
      <select name="_action_type[0]">
        <option value="fileinto" selected="selected">Move</option>
      </select>
      <select name="_action_mailbox[0]">
        <option value="B&amp;APw-ro" selected="selected">Büro</option>
      </select>
    </form>
    """
    rule = parse_filter_form_html(elastic_html)
    assert rule.name == "Work Mail"
    assert rule.enabled is True
    assert rule.join == "allof"
    assert rule.tests == (
        HeaderTest(
            headers=("subject",),
            patterns=("Invoice", "Receipt"),
            match_type="contains",
        ),
    )
    assert rule.actions == (FileintoAction(mailbox="Büro"),)

    larry_html = """
    <form name="filterform">
      <input type="text" name="_name" value="Disabled Redirect" />
      <input type="checkbox" name="_enabled" value="1" />
      <input type="radio" name="_join" value="allof" />
      <input type="radio" name="_join" value="anyof" />
      <input type="radio" name="_join" value="any" checked="checked" />
      <select name="_action_type[0]">
        <option value="redirect" selected="selected">Redirect</option>
      </select>
      <input type="text" name="_action_target[0]" value="alice" />
      <select name="_action_target_domain[0]">
        <option value="example.org" selected="selected">example.org</option>
      </select>
    </form>
    """
    rule2 = parse_filter_form_html(larry_html)
    assert rule2.name == "Disabled Redirect"
    assert rule2.enabled is False
    assert rule2.join == "any"
    assert rule2.tests == ()
    assert rule2.actions == (RedirectAction(address="alice@example.org"),)


def test_serialise_rules_roundtrip() -> None:
    rules = [
        RoundcubeRule(
            name="Move Invoices",
            enabled=True,
            join="anyof",
            tests=(
                HeaderTest(
                    headers=("Subject",),
                    patterns=("Invoice",),
                    match_type="contains",
                ),
            ),
            actions=(
                FileintoAction(mailbox="Finance/Büro"),
                SimpleAction(kind="stop"),
            ),
        ),
        RoundcubeRule(
            name="Paused",
            enabled=False,
            join="any",
            tests=(),
            actions=(SimpleAction(kind="keep"),),
        ),
    ]
    sieve_text = serialise_rules_to_sieve(rules)
    assert 'require ["fileinto"];' in sieve_text
    assert "# rule:[Move Invoices]" in sieve_text
    assert "if false # true" in sieve_text

    recompiled = compile_sieve_to_rules(sieve_text)
    assert recompiled == rules


def test_parse_form_capabilities_and_rule_list() -> None:
    html = """
    <form id="filterform">
      <select name="_action_type[0]">
        <option value="fileinto">Move</option>
        <option value="notify">Notify</option>
      </select>
      <select name="_action_target_domain[0]">
        <option value="corp.example">corp.example</option>
        <option value="mail.example">mail.example</option>
      </select>
      <select name="_action_notifymethod[0]">
        <option value="mailto">Email</option>
        <option value="sms">SMS</option>
      </select>
      <div id="action_notifyfrom0"></div>
    </form>
    """
    caps = parse_form_capabilities(html)
    assert "fileinto" in caps.extensions
    assert "enotify" in caps.extensions
    assert caps.redirect_domains == ("corp.example", "mail.example")
    assert caps.notify_methods == ("mailto", "sms")

    exec_js = (
        'this.managesieve_updatelist("list",{"list":'
        '[{"id":0,"name":"First","class":""},'
        '{"id":1,"name":"Second","class":"disabled"}]});'
    )
    summaries = parse_rule_list_from_exec(exec_js)
    assert len(summaries) == 2
    assert summaries[0].fid == 0
    assert summaries[0].disabled is False
    assert summaries[1].fid == 1
    assert summaries[1].name == "Second"
    assert summaries[1].disabled is True
