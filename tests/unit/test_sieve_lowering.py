"""Unit tests for strict Roundcube Sieve validation and lowering."""

from __future__ import annotations

import pytest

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
    SetAction,
    SimpleAction,
    SizeTest,
    SpamtestTest,
    StringTest,
    VacationAction,
)
from roundcube_managesieve_bridge.sieve.lowering import (
    ROUNDCUBE_FORM_EXTENSIONS,
    LoweringContext,
    compile_sieve_to_rules,
)


def test_empty_and_unconditional_actions() -> None:
    assert compile_sieve_to_rules("") == []
    assert compile_sieve_to_rules('require ["fileinto"];\n') == []

    rules = compile_sieve_to_rules(
        'require ["fileinto"];\nfileinto "INBOX";\nstop;\n'
    )
    assert len(rules) == 1
    assert rules[0].join == "any"
    assert rules[0].tests == ()
    assert rules[0].actions == (
        FileintoAction("INBOX"),
        SimpleAction("stop"),
    )


def test_de_morgan_and_leaf_negations() -> None:
    rules = compile_sieve_to_rules(
        'require ["fileinto", "relational", "spamtest"];\n'
        'if not allof (header :is "Subject" "a", size :over 10K) {\n'
        '  fileinto "Small";\n'
        "}\n"
        'if not spamtest :value "ge" "5" {\n'
        "  keep;\n"
        "}\n"
    )
    assert len(rules) == 2
    r0 = rules[0]
    assert r0.join == "anyof"
    assert r0.tests[0] == HeaderTest(
        headers=("Subject",), patterns=("a",), not_flag=True
    )
    assert r0.tests[1] == SizeTest(direction="under", size_value=10241, unit="")
    r1 = rules[1]
    assert r1.tests == (SpamtestTest(op="value-lt", target="5"),)


def test_terminal_if_elsif_else_uses_stop_without_variables() -> None:
    ctx = LoweringContext(
        supported_extensions=ROUNDCUBE_FORM_EXTENSIONS - {"variables"}
    )
    src = (
        'require ["fileinto"];\n'
        "# rule:[One]\n"
        'if header :is "Subject" "1" { fileinto "A"; }\n'
        "# rule:[Two]\n"
        'elsif header :is "Subject" "2" { fileinto "B"; }\n'
        "# rule:[Fallback]\n"
        "else { keep; }\n"
    )
    rules = compile_sieve_to_rules(src, ctx)
    assert len(rules) == 3
    assert rules[0].name == "One"
    assert rules[0].actions == (FileintoAction("A"), SimpleAction("stop"))
    assert rules[1].name == "Two"
    assert rules[1].actions == (FileintoAction("B"), SimpleAction("stop"))
    assert rules[2].name == "Fallback"
    assert rules[2].join == "any"
    assert rules[2].actions == (SimpleAction("keep"),)


def test_non_terminal_elsif_and_nested_if_use_variables() -> None:
    src = (
        'require ["fileinto"];\n'
        'if header :is "From" "a@b.test" {\n'
        '  if header :contains "Subject" "vip" {\n'
        '    fileinto "VIP";\n'
        "  }\n"
        "}\n"
        'elsif header :is "From" "c@d.test" {\n'
        '  fileinto "Other";\n'
        "}\n"
        'fileinto "All";\n'
    )
    rules = compile_sieve_to_rules(src)
    # Branch 1 sets rcb_b1 and rcb_p2, inner if guarded by rcb_p2,
    # elsif guarded by not rcb_b1, trailing unconditional rule.
    assert any(
        isinstance(a, SetAction) and a.name.startswith("rcb_b")
        for r in rules
        for a in r.actions
    )
    assert rules[-1].join == "any"
    assert rules[-1].actions == (FileintoAction("All"),)


def test_mixed_allof_anyof_lowering_and_missing_variables_rejection() -> None:
    src = (
        'require ["fileinto", "duplicate"];\n'
        'if allof (header :is "Subject" "x", '
        'anyof (header :is "From" "a", duplicate :seconds 60)) {\n'
        '  fileinto "Dups";\n'
        "}\n"
    )
    rules = compile_sieve_to_rules(src)
    assert len(rules) >= 3
    assert any(isinstance(t, DuplicateTest) for r in rules for t in r.tests)

    no_vars = LoweringContext(
        supported_extensions=ROUNDCUBE_FORM_EXTENSIONS - {"variables"}
    )
    with pytest.raises(SieveUnsupportedError, match="variables"):
        compile_sieve_to_rules(src, no_vars)


def test_match_var_clobber_rejected() -> None:
    src = (
        'require ["fileinto", "variables"];\n'
        'if header :matches "Subject" "*" {\n'
        '  if header :matches "From" "*" {\n'
        "    keep;\n"
        "  }\n"
        '  fileinto "${1}";\n'
        "}\n"
    )
    with pytest.raises(SieveUnsupportedError, match="overwrites match"):
        compile_sieve_to_rules(src)


def test_all_supported_tests_and_actions() -> None:
    src = (
        'require ["fileinto", "copy", "reject", "imap4flags", "editheader", '
        '"vacation-seconds", "variables", "enotify", "body", "date", "index", '
        '"mime", "envelope", "subaddress", "relational", "regex", '
        '"comparator-i;ascii-numeric"];\n'
        "if allof (\n"
        '  address :user :is "From" "alice",\n'
        '  envelope :domain :contains "To" "example.com",\n'
        '  exists :mime :anychild :param "name" "Content-Type",\n'
        '  body :content "text/plain" :regex "hello.*",\n'
        '  date :index 1 :last :is "Date" "year" "2026",\n'
        '  currentdate :value "ge" :comparator "i;ascii-numeric" "hour" "09",\n'
        '  string :is "${x}" "val"\n'
        ") {\n"
        '  fileinto :copy "Folder";\n'
        '  redirect :copy "fwd@example.com";\n'
        '  reject "No thanks";\n'
        '  addflag ["\\\\Seen", "$Custom"];\n'
        '  addheader :last "X-Test" "1";\n'
        '  deleteheader :index 1 :last :is "X-Old" "abc";\n'
        '  vacation :seconds 3600 :subject "OOO" :from "me@example.com" '
        ':addresses ["me@example.com"] "Away";\n'
        '  set :lower "myvar" "HELLO";\n'
        '  notify :importance "1" :from "me@example.com" '
        ':message "Ping" :options ["opt=1"] "mailto:you@example.com";\n'
        "}\n"
    )
    rules = compile_sieve_to_rules(src)
    assert len(rules) == 1
    r = rules[0]
    assert isinstance(r.tests[0], AddressTest)
    assert isinstance(r.tests[1], AddressTest)
    assert isinstance(r.tests[2], ExistsTest)
    assert isinstance(r.tests[3], BodyTest)
    assert isinstance(r.tests[4], DateTest)
    assert isinstance(r.tests[5], DateTest)
    assert isinstance(r.tests[6], StringTest)
    assert r.actions == (
        FileintoAction("Folder", copy=True),
        RedirectAction("fwd@example.com", copy=True),
        RejectAction("No thanks", is_ereject=False),
        FlagAction("addflag", ("\\Seen", "$Custom")),
        AddheaderAction("X-Test", "1", last=True),
        DeleteheaderAction(
            "X-Old", ("abc",), match_type="is", index="1", last=True
        ),
        VacationAction(
            reason="Away",
            subject="OOO",
            from_addr="me@example.com",
            addresses=("me@example.com",),
            interval="3600",
            interval_type="seconds",
        ),
        SetAction("myvar", "HELLO", modifiers=("lower",)),
        NotifyAction(
            method="mailto",
            target="you@example.com",
            message="Ping",
            from_addr="me@example.com",
            importance="1",
            options=("opt=1",),
        ),
    )


@pytest.mark.parametrize(
    ("src", "err_fragment"),
    [
        ('require ["include"]; include "other";', "not supported"),
        ('fileinto "INBOX";', "without 'require'"),
        ('if header :is "Subject" " a " { keep; }', "whitespace"),
        ('if header :is "Subject" "" { keep; }', "Empty"),
        ('require ["reject"]; reject "<b>no</b>";', "HTML-like"),
        ('require ["fileinto"]; fileinto "<b>x</b>";', "HTML-like"),
        (
            'require ["date"]; if date :zone "+0000" :is "Date" "year" "2026" '
            "{ keep; }",
            ":zone",
        ),
        (
            'require ["date"]; if currentdate :is "month" "13" { keep; }',
            "Roundcube format",
        ),
        (
            'require ["editheader"]; deleteheader :last "X-Test";',
            "requires ':index'",
        ),
        ('require ["variables"]; set "bad-name" "1";', "must match"),
        ('redirect "not-an-email";', "valid email"),
        (
            'if address :is "X-Non-Addr" "a@b.test" { keep; }',
            "address header list",
        ),
        (
            'require ["encoded-character"]; if header :is "Subject" '
            '"${hex:41}" { keep; }',
            "not supported",
        ),
    ],
)
def test_strict_rejections(src: str, err_fragment: str) -> None:
    with pytest.raises(SieveUnsupportedError, match=err_fragment):
        compile_sieve_to_rules(src)


def test_redirect_domain_and_disabled_checks() -> None:
    ctx_disabled = LoweringContext(disabled_actions=frozenset({"redirect"}))
    with pytest.raises(SieveUnsupportedError, match="disabled"):
        compile_sieve_to_rules('redirect "a@example.com";', ctx_disabled)

    ctx_domains = LoweringContext(redirect_domains=("allowed.test",))
    with pytest.raises(SieveUnsupportedError, match="managesieve_domains"):
        compile_sieve_to_rules('redirect "a@other.test";', ctx_domains)
    rules = compile_sieve_to_rules('redirect "a@allowed.test";', ctx_domains)
    assert rules[0].actions == (RedirectAction("a@allowed.test"),)
