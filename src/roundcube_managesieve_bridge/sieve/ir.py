"""Typed intermediate representation for Roundcube filter rules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, slots=True)
class TrueTest:
    """Unconditional ``true`` or ``false`` test."""

    not_flag: bool = False


@dataclass(frozen=True, slots=True)
class HeaderTest:
    """RFC 5228 ``header`` test with optional ``index`` and ``mime`` tags."""

    headers: tuple[str, ...]
    patterns: tuple[str, ...]
    match_type: str = "is"
    comparator: str = ""
    not_flag: bool = False
    index: int | None = None
    index_last: bool = False
    mime_part: str = ""
    mime_type: str = ""
    mime_param: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AddressTest:
    """RFC 5228 ``address`` or ``envelope`` test."""

    kind: Literal["address", "envelope"]
    headers: tuple[str, ...]
    patterns: tuple[str, ...]
    address_part: str = "all"
    match_type: str = "is"
    comparator: str = ""
    not_flag: bool = False
    index: int | None = None
    index_last: bool = False
    mime_part: str = ""
    mime_type: str = ""
    mime_param: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ExistsTest:
    """RFC 5228 ``exists`` test."""

    headers: tuple[str, ...]
    not_flag: bool = False
    mime_part: str = ""
    mime_type: str = ""
    mime_param: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SizeTest:
    """RFC 5228 ``size`` test."""

    direction: Literal["over", "under"]
    size_value: int
    unit: Literal["", "K", "M", "G"] = ""


@dataclass(frozen=True, slots=True)
class BodyTest:
    """RFC 5173 ``body`` test."""

    patterns: tuple[str, ...]
    transform: Literal["text", "raw", "content"] = "text"
    content_types: tuple[str, ...] = ()
    match_type: str = "is"
    comparator: str = ""
    not_flag: bool = False


@dataclass(frozen=True, slots=True)
class DateTest:
    """RFC 5260 ``date`` or ``currentdate`` test."""

    is_currentdate: bool
    header: str
    part: str
    patterns: tuple[str, ...]
    match_type: str = "is"
    comparator: str = ""
    not_flag: bool = False
    index: int | None = None
    index_last: bool = False


@dataclass(frozen=True, slots=True)
class StringTest:
    """RFC 5229 ``string`` test."""

    sources: tuple[str, ...]
    patterns: tuple[str, ...]
    match_type: str = "is"
    comparator: str = ""
    not_flag: bool = False


@dataclass(frozen=True, slots=True)
class SpamtestTest:
    """RFC 3685 ``spamtest`` test."""

    op: str
    target: str


@dataclass(frozen=True, slots=True)
class DuplicateTest:
    """RFC 7352 ``duplicate`` test."""

    not_flag: bool = False
    handle: str = ""
    header: str = ""
    uniqueid: str = ""
    seconds: str = ""
    last: bool = False


RuleTest = (
    TrueTest
    | HeaderTest
    | AddressTest
    | ExistsTest
    | SizeTest
    | BodyTest
    | DateTest
    | StringTest
    | SpamtestTest
    | DuplicateTest
)


@dataclass(frozen=True, slots=True)
class FileintoAction:
    """RFC 5228 ``fileinto`` action with optional ``:copy``."""

    mailbox: str
    copy: bool = False


@dataclass(frozen=True, slots=True)
class RedirectAction:
    """RFC 5228 ``redirect`` action with optional ``:copy``."""

    address: str
    copy: bool = False


@dataclass(frozen=True, slots=True)
class RejectAction:
    """RFC 5429 ``reject`` or ``ereject`` action."""

    reason: str
    is_ereject: bool = False


@dataclass(frozen=True, slots=True)
class SimpleAction:
    """Argument-free ``keep``, ``discard``, or ``stop`` action."""

    kind: Literal["keep", "discard", "stop"]


@dataclass(frozen=True, slots=True)
class FlagAction:
    """RFC 5232 ``setflag``, ``addflag``, or ``removeflag`` action."""

    kind: Literal["setflag", "addflag", "removeflag"]
    flags: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AddheaderAction:
    """RFC 5293 ``addheader`` action."""

    name: str
    value: str
    last: bool = False


@dataclass(frozen=True, slots=True)
class DeleteheaderAction:
    """RFC 5293 ``deleteheader`` action."""

    name: str
    patterns: tuple[str, ...] = ()
    match_type: str = "is"
    comparator: str = ""
    index: str = ""
    last: bool = False


@dataclass(frozen=True, slots=True)
class VacationAction:
    """RFC 5230 / RFC 6131 ``vacation`` action."""

    reason: str
    subject: str = ""
    from_addr: str = ""
    addresses: tuple[str, ...] = ()
    interval: str = ""
    interval_type: Literal["days", "seconds"] = "days"


@dataclass(frozen=True, slots=True)
class SetAction:
    """RFC 5229 ``set`` variable action."""

    name: str
    value: str
    modifiers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NotifyAction:
    """RFC 5435 ``notify`` action."""

    method: str
    target: str
    message: str = ""
    from_addr: str = ""
    importance: str = "2"
    options: tuple[str, ...] = ()


RuleAction = (
    FileintoAction
    | RedirectAction
    | RejectAction
    | SimpleAction
    | FlagAction
    | AddheaderAction
    | DeleteheaderAction
    | VacationAction
    | SetAction
    | NotifyAction
)


@dataclass(frozen=True, slots=True)
class RoundcubeRule:
    """Single Roundcube filter rule ready for form encoding/serialisation."""

    name: str
    enabled: bool
    join: Literal["allof", "anyof", "any"]
    tests: tuple[RuleTest, ...]
    actions: tuple[RuleAction, ...]
