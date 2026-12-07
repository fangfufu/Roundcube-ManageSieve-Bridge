"""Pure-Python RFC 5228 Sieve compiler, validator, and Roundcube codec."""

from roundcube_managesieve_bridge.sieve.errors import (
    SieveCompileError,
    SieveParseError,
    SieveUnsupportedError,
)
from roundcube_managesieve_bridge.sieve.form_decoder import (
    parse_filter_form_html,
)
from roundcube_managesieve_bridge.sieve.form_encoder import encode_rule_form
from roundcube_managesieve_bridge.sieve.ir import RoundcubeRule
from roundcube_managesieve_bridge.sieve.lowering import (
    ROUNDCUBE_FORM_EXTENSIONS,
    LoweringContext,
    compile_sieve_to_rules,
)
from roundcube_managesieve_bridge.sieve.serialiser import (
    serialise_rules_to_sieve,
)

__all__ = [
    "LoweringContext",
    "ROUNDCUBE_FORM_EXTENSIONS",
    "RoundcubeRule",
    "SieveCompileError",
    "SieveParseError",
    "SieveUnsupportedError",
    "compile_sieve_to_rules",
    "encode_rule_form",
    "parse_filter_form_html",
    "serialise_rules_to_sieve",
]
