"""Sigma to VPL, the rule language of the Varpulis detection engine.

A Sigma rule becomes a stream: the rule's condition in a `.where()`, and an
`.emit()` that carries the rule's identity and the fields it looked at. A
correlation rule becomes what VPL has natively instead of a search pipeline:

* `temporal_ordered` is a sequence, `A as a -> B where host == a.host as b`,
  judged in the time the events carry (`.within()`), with one match for each
  event that ends one (`.latest()`);
* `temporal` is the same in any order, `A as a and B as b`;
* the counts (`event_count`, `value_count`, `value_sum`...) are an aggregate per
  group in windows of the timespan; one of at least N that a temporal rule reads
  is a sequence of N events, known as soon as the Nth is there.

String matching is case-insensitive unless the rule says `|cased`, as Sigma
specifies: the field is lowered and the value is lowered here. Values are
written as single-quoted VPL strings, which are raw (a backslash is a
backslash, even last, and `''` is one quote), so a Windows path goes through
exactly as the rule wrote it.
"""

from __future__ import annotations

import operator
import re
from dataclasses import dataclass, field
from decimal import Decimal
from itertools import combinations
from typing import Any, ClassVar

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.correlations import (
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationType,
)
from sigma.exceptions import (
    SigmaConfigurationError,
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaPlaceholderError,
)
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    Placeholder,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExpansion,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SigmaTimestampPart,
    SpecialChars,
)

# ---------------------------------------------------------------------------
# Event types
# ---------------------------------------------------------------------------

#: Sysmon categories, named as `varpulis simulate` names Sysmon events it
#: reads from JSON lines (by `EventID` on the Sysmon channel). A category that
#: covers several Sysmon events (`registry_event` is events 12, 13 and 14, as
#: in pySigma's Sysmon pipeline) reads all of their types.
SYSMON_EVENT_TYPES: dict[str, str | tuple[str, ...]] = {
    "process_creation": "SysmonProcessCreate",
    "file_change": "SysmonFileCreateTime",
    "network_connection": "SysmonNetworkConnect",
    "process_termination": "SysmonProcessTerminate",
    "driver_load": "Sysmon6",
    "image_load": "SysmonImageLoad",
    "create_remote_thread": "SysmonCreateRemoteThread",
    "raw_access_thread": "Sysmon9",
    "process_access": "SysmonProcessAccess",
    "file_event": "SysmonFileCreate",
    "registry_add": "SysmonRegistryAddDel",
    "registry_delete": "SysmonRegistryAddDel",
    "registry_set": "SysmonRegistryValueSet",
    "registry_rename": "Sysmon14",
    "registry_event": ("SysmonRegistryAddDel", "SysmonRegistryValueSet", "Sysmon14"),
    "create_stream_hash": "SysmonFileCreateStreamHash",
    "pipe_created": ("SysmonPipeCreated", "SysmonPipeConnected"),
    "wmi_event": ("Sysmon19", "Sysmon20", "Sysmon21"),
    "dns_query": "SysmonDnsQuery",
    "file_delete": "SysmonFileDelete",
    "clipboard_capture": "Sysmon24",
    "process_tampering": "Sysmon25",
    "file_delete_detected": "Sysmon26",
    "file_block_executable": "Sysmon27",
    "file_block_shredding": "Sysmon28",
    "file_executable_detected": "Sysmon29",
    "sysmon_status": ("Sysmon4", "Sysmon16"),
    "sysmon_error": "Sysmon255",
}

#: The name of each Sysmon event by its `EventID`; one that is not here is
#: `Sysmon` and its number.
SYSMON_EVENT_NAMES: dict[int, str] = {
    1: "SysmonProcessCreate",
    2: "SysmonFileCreateTime",
    3: "SysmonNetworkConnect",
    5: "SysmonProcessTerminate",
    7: "SysmonImageLoad",
    8: "SysmonCreateRemoteThread",
    10: "SysmonProcessAccess",
    11: "SysmonFileCreate",
    12: "SysmonRegistryAddDel",
    13: "SysmonRegistryValueSet",
    15: "SysmonFileCreateStreamHash",
    17: "SysmonPipeCreated",
    18: "SysmonPipeConnected",
    22: "SysmonDnsQuery",
    23: "SysmonFileDelete",
}

#: Windows categories that are one event of a channel, as the Sigma taxonomy
#: defines them: the rule reads the channel's event type (`ps_script` reads
#: `WindowsPowershell`, the type of every line of that channel) and tests the
#: EventID, so a rule written for the channel sees the same lines.
WINDOWS_CHANNEL_EVENTS: dict[str, tuple[str, int]] = {
    "ps_module": ("powershell", 4103),
    "ps_script": ("powershell", 4104),
    "ps_classic_start": ("powershell-classic", 400),
    "ps_classic_provider_start": ("powershell-classic", 600),
    "ps_classic_script": ("powershell-classic", 800),
}

#: Fields an analyst needs to act on an alert, per event type. They are added
#: to the rule's own fields in every `.emit()`; one the event does not carry is
#: left out of the alert, so listing both `Computer` (Windows event logs) and
#: `Hostname` (some exports) costs nothing.
CONTEXT_FIELDS: dict[str, list[str]] = {
    "SysmonProcessCreate": ["Computer", "Hostname", "User", "Image", "CommandLine", "ParentImage", "ParentCommandLine"],
    "SysmonNetworkConnect": ["Computer", "Hostname", "User", "Image", "SourceIp", "DestinationIp", "DestinationPort", "DestinationHostname"],
    "SysmonImageLoad": ["Computer", "Hostname", "Image", "ImageLoaded"],
    "SysmonCreateRemoteThread": ["Computer", "Hostname", "SourceImage", "TargetImage"],
    "SysmonProcessAccess": ["Computer", "Hostname", "SourceImage", "TargetImage", "GrantedAccess"],
    "SysmonFileCreate": ["Computer", "Hostname", "Image", "TargetFilename"],
    "SysmonFileDelete": ["Computer", "Hostname", "Image", "TargetFilename"],
    "SysmonRegistryAddDel": ["Computer", "Hostname", "Image", "TargetObject"],
    "SysmonRegistryValueSet": ["Computer", "Hostname", "Image", "TargetObject", "Details"],
    "SysmonDnsQuery": ["Computer", "Hostname", "Image", "QueryName"],
    "SysmonPipeCreated": ["Computer", "Hostname", "Image", "PipeName"],
    "WindowsSecurity": ["Computer", "EventID", "SubjectUserName", "TargetUserName", "IpAddress", "WorkstationName", "LogonType"],
    "Proxy": ["c-ip", "cs-username", "cs-method", "cs-host", "c-uri", "sc-status", "c-useragent"],
    "Webserver": ["c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "cs-user-agent"],
}

VPL_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

#: Words VPL reads as its own where an expression reads a field.
VPL_WORDS = {"if", "then", "else", "not", "null", "true", "false"}

#: What an alert says besides the fields of its events.
ALERT_NAMES = ("event_type", "timestamp", "rule", "sigma_id", "level", "mitre")


def camel(*words: str | None) -> str:
    """`('windows', 'process_creation')` -> `WindowsProcessCreation`."""
    parts = []
    for word in words:
        if word:
            parts.extend(p for p in re.split(r"[^A-Za-z0-9]+", word) if p)
    name = "".join(p[:1].upper() + p[1:] for p in parts)
    if not name or not name[0].isalpha():
        name = "Event" + name
    return name


def event_ids(item: Any) -> frozenset[int] | None:
    """The `EventID`s that a condition lets through, or None when it does not
    say: one of another field, a negation, an `or` that has one of these."""
    if isinstance(item, ConditionFieldEqualsValueExpression):
        if item.field == "EventID" and isinstance(item.value, SigmaNumber):
            number = item.value.number
            return frozenset([int(number)]) if number == int(number) else None
        return None
    if isinstance(item, (ConditionAND, ConditionOR)):
        ids = [event_ids(arg) for arg in item.args]
        said = [each for each in ids if each is not None]
        if isinstance(item, ConditionAND):
            return frozenset.intersection(*said) if said else None
        return frozenset.union(*said) if said and len(said) == len(ids) else None
    return None


def sysmon_event_types(rule: SigmaRule) -> list[str]:
    """The events that a rule on the Sysmon log reads, by their own names, or
    the log's name when its conditions do not say which."""
    ids = [event_ids(condition.parsed) for condition in rule.detection.parsed_condition]
    said = [each for each in ids if each]
    if not said or len(said) < len(ids):
        return ["WindowsSysmon"]
    return [SYSMON_EVENT_NAMES.get(i, f"Sysmon{i}") for i in sorted(frozenset.union(*said))]


def event_types_for(rule: SigmaRule | None) -> list[str]:
    """The VPL event types a rule's log source is read from.

    Windows categories are Sysmon's (the names `varpulis simulate` gives Sysmon
    JSON lines), several of them for a category that covers several Sysmon
    events; the PowerShell categories are their channel. A rule on the Sysmon
    log (`service: sysmon`) reads the events that its `EventID`s name. Anything
    else is the log source in CamelCase, product first: `windows`/`security` is
    `WindowsSecurity`, `linux`/`process_creation` is `LinuxProcessCreation`,
    `proxy` is `Proxy`.
    """
    if rule is None:
        return ["Event"]
    ls = rule.logsource
    if ls.product == "windows" and ls.service == "sysmon" and not ls.category:
        return sysmon_event_types(rule)
    if ls.product == "windows" and not ls.service:
        if ls.category in SYSMON_EVENT_TYPES:
            types = SYSMON_EVENT_TYPES[ls.category]
            return [types] if isinstance(types, str) else list(types)
        if ls.category in WINDOWS_CHANNEL_EVENTS:
            return [camel("windows", WINDOWS_CHANNEL_EVENTS[ls.category][0])]
    return [camel(ls.product, ls.service or ls.category) if (ls.product or ls.service or ls.category) else "Event"]


def channel_event_id(rule: SigmaRule) -> int | None:
    """The EventID a Windows category stands for within its channel."""
    ls = rule.logsource
    if ls.product == "windows" and not ls.service and ls.category in WINDOWS_CHANNEL_EVENTS:
        return WINDOWS_CHANNEL_EVENTS[ls.category][1]
    return None


#: Where a Windows event happened: `Computer` in Windows event logs, `Hostname`
#: in some exports (NXLog, the OTRF/Mordor datasets). Every alert from a
#: Windows log source carries whichever the event has.
WINDOWS_HOST: list[str] = ["Computer", "Hostname"]


def context_fields(event_types: list[str]) -> list[str]:
    fields: list[str] = []
    for t in event_types:
        if t.startswith(("Windows", "Sysmon")):
            fields += WINDOWS_HOST
        fields += CONTEXT_FIELDS.get(t, [])
    return list(dict.fromkeys(fields))


def vpl_str(text: str) -> str:
    """A raw single-quoted VPL string: nothing escapes, `''` is one quote."""
    return "'" + text.replace("'", "''") + "'"


def vpl_field(name: str) -> str:
    """How an expression reads a field: dots read nested objects, and a part
    that is not an identifier (`cs-uri-query`, W3C web and proxy logs) or is a
    word of VPL (`if`) goes between backticks."""
    parts = []
    for part in name.split("."):
        if VPL_IDENTIFIER.match(part) and part not in VPL_WORDS:
            parts.append(part)
        elif part and "`" not in part and "\n" not in part:
            parts.append(f"`{part}`")
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                f"field '{name}' cannot be written in VPL: rename it with a processing pipeline"
            )
    return ".".join(parts)


def vpl_key(name: str) -> str:
    """The name of a field in an alert: an identifier, so `cs-uri-query`
    becomes `cs_uri_query`."""
    key = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if key in VPL_WORDS:
        return f"`{key}`"
    return key if re.match(r"[A-Za-z_]", key) else "_" + key


def unique(wanted: str, taken: set[str], separator: str = "") -> str:
    """`wanted`, or numbered from 2 when something else has that name."""
    name, n = wanted, 1
    while name in taken:
        n += 1
        name = f"{wanted}{separator}{n}"
    taken.add(name)
    return name


def vpl_number(number: int | float) -> str:
    """A number as VPL writes it: an integer of 64 bits, or digits with a decimal point."""
    if isinstance(number, int) and abs(number) < 2**63:
        return str(number)
    text = format(Decimal(str(number)), "f")
    return text if "." in text else text + ".0"


#: A text that is how a number is written, and so may have been logged as one.
NUMBER_TEXT = re.compile(r"0|-?[1-9]\d*|-?(0|[1-9]\d{0,14})\.\d*[1-9]", re.ASCII)


# Characters with a meaning in Rust regex syntax. Rust accepts a backslash
# before any ASCII punctuation, so escaping these is always safe.
_RE_META = set("\\.+*?()|[]{}^$#&-~")


def re_escape(text: str) -> str:
    return "".join("\\" + c if c in _RE_META else c for c in text)


# PCRE constructs Rust's regex (linear time, no backtracking) refuses.
_UNSUPPORTED_RE = [
    (re.compile(r"\(\?[=!]"), "look-ahead"),
    (re.compile(r"\(\?<[=!]"), "look-behind"),
    (re.compile(r"(?<!\\)\\[1-9]"), "a back-reference"),
    (re.compile(r"\(\?>"), "an atomic group"),
    (re.compile(r"(?<!\\)[*+?}]\+"), "a possessive quantifier"),
]


def referenced_first(rules: list[Any]) -> list[Any]:
    """The rules in an order where each comes after every rule it refers to: a
    referenced rule moves up to just before the first rule that needs it, and
    the order is otherwise kept.

    pySigma sorts a collection with a comparison that is only a partial order
    ("A is referenced by B"), and a sort does not turn a partial order into a
    topological one: loaded from a directory, in the file system's order, a
    correlation could stay ahead of a rule it refers to, and converting it
    failed with "Conversion result not available" (SigmaHQ/pySigma#552)."""
    # Backreferences cover every way a rule refers to another: a correlation's
    # rules, and the rules an extended condition names.
    refers_to: dict[int, list[Any]] = {}
    for rule in rules:
        for referencing in getattr(rule, "_backreferences", []):
            refers_to.setdefault(id(referencing), []).append(rule)
    ordered: list[Any] = []
    placed: set[int] = set()

    def place(rule: Any) -> None:
        if id(rule) in placed:
            return
        placed.add(id(rule))
        for referenced in refers_to.get(id(rule), []):
            place(referenced)
        ordered.append(rule)

    for rule in rules:
        place(rule)
    return ordered


# ---------------------------------------------------------------------------
# What conversion produces, before it is written out as VPL
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class VplRule:
    """A Sigma rule converted: conditions over the events of its log source."""

    rule: SigmaRule
    event_types: list[str]
    #: One per condition of the rule: it matches when any of them does.
    conditions: list[str]
    fields: list[str]
    #: The test that picks the rule's events in their channel.
    channel: str | None = None
    name: str = ""
    late: ClassVar[bool] = False

    @property
    def where(self) -> str:
        where = self.conditions[0]
        if len(self.conditions) > 1:
            where = " or ".join(f"({c})" for c in self.conditions)
        return f"{self.channel} and ({where})" if self.channel else where


#: The conditions of a correlation: how VPL writes them, and what they say.
OPERATORS = {
    SigmaCorrelationConditionOperator.LT: ("<", operator.lt),
    SigmaCorrelationConditionOperator.LTE: ("<=", operator.le),
    SigmaCorrelationConditionOperator.GT: (">", operator.gt),
    SigmaCorrelationConditionOperator.GTE: (">=", operator.ge),
    SigmaCorrelationConditionOperator.EQ: ("==", operator.eq),
    SigmaCorrelationConditionOperator.NEQ: ("!=", operator.ne),
}

#: What each type measures in a window, over the `value` its events bring.
AGGREGATES = {
    SigmaCorrelationType.EVENT_COUNT: "count()",
    SigmaCorrelationType.VALUE_COUNT: "count_distinct(value)",
    SigmaCorrelationType.VALUE_SUM: "sum(value)",
    SigmaCorrelationType.VALUE_AVG: "avg(value)",
    SigmaCorrelationType.VALUE_PERCENTILE: "percentile(value, {percentile})",
    SigmaCorrelationType.VALUE_MEDIAN: "median(value)",
    SigmaCorrelationType.TEMPORAL: "count_distinct(value)",
    SigmaCorrelationType.TEMPORAL_ORDERED: "count_distinct(value)",
}
TEMPORAL = (SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.TEMPORAL_ORDERED)

#: Up to how many events, or values, a count that a temporal correlation reads
#: is matched one by one. At these numbers an event of a group that keeps
#: reaching the count costs about a quarter of a millisecond: each one is
#: compared with the counts under way, and each value with those before it.
MOST_STEPS = {SigmaCorrelationType.EVENT_COUNT: 100, SigmaCorrelationType.VALUE_COUNT: 20}


@dataclass(eq=False)
class VplCorrelation:
    """A correlation rule, checked. Its streams are written with the program."""

    rule: SigmaCorrelationRule
    #: What it refers to, in its order.
    rules: list[VplRule | VplCorrelation]
    name: str = ""
    #: The name its alerts, and its streams, give to each group-by field.
    keys: dict[str, str] = field(default_factory=dict)
    event_types: ClassVar[list[str]] = []

    @property
    def group(self) -> list[str]:
        return list(dict.fromkeys(self.rule.group_by or []))

    @property
    def seconds(self) -> int:
        return self.rule.timespan.seconds

    @property
    def everything(self) -> bool:
        """A temporal correlation that asks for all its rules."""
        condition, n = self.rule.condition, len(self.rules)
        most = [k for k in range(1, n + 1) if OPERATORS[condition.op][1](k, condition.count)]
        return self.rule.type in TEMPORAL and most == [n]

    @property
    def possible(self) -> bool:
        """Whether a group that has an event can meet the condition."""
        condition, rules = self.rule.condition, len(self.rules)
        if self.measured and self.rule.type != SigmaCorrelationType.VALUE_COUNT:
            return True
        near = {int(condition.count) + d for d in (-1, 0, 1)}
        counts = {1, rules} | near if self.rule.type in TEMPORAL else {1} | near
        most = rules if self.rule.type in TEMPORAL else max(counts)
        return any(OPERATORS[condition.op][1](k, condition.count) for k in counts if 1 <= k <= most)

    @property
    def windowed(self) -> bool:
        """What it says is known when a window of the timespan ends."""
        return not self.everything or len(self.rules) == 1

    @property
    def steps(self) -> int | None:
        """How many events reach a count of at least N, when a few do: it is then known at the last of them."""
        condition = self.rule.condition
        if not self.windowed or self.rule.type not in MOST_STEPS:
            return None
        if condition.op == SigmaCorrelationConditionOperator.GTE:
            n = -int(-condition.count // 1)
        elif condition.op == SigmaCorrelationConditionOperator.GT:
            n = int(condition.count // 1) + 1
        else:
            return None
        return n if 2 <= n <= MOST_STEPS[self.rule.type] else None

    @property
    def late(self) -> bool:
        """A temporal correlation reads it at the end of its window, after the events it is about."""
        return self.windowed and self.steps is None

    def named_in(self, i: int, name: str) -> str:
        """What the rule at place `i` calls a field: its alias there, if it has one."""
        alias = (self.rule.aliases.aliases if self.rule.aliases else {}).get(name)
        for reference, alias_name in alias.mapping.items() if alias else ():
            if reference.reference == self.rule.rules[i].reference:
                return alias_name
        return name

    @property
    def measured(self) -> list[str]:
        """The fields whose values it counts, sums... Events and rules are counted whatever they hold."""
        if self.rule.type in (SigmaCorrelationType.EVENT_COUNT, *TEMPORAL):
            return []
        measured = getattr(self.rule.condition, "fieldref", None) or []
        return [measured] if isinstance(measured, str) else list(measured)


# ---------------------------------------------------------------------------
# The backend
# ---------------------------------------------------------------------------


class VarpulisBackend(TextQueryBackend):
    """Convert Sigma rules, correlations included, into a VPL program."""

    name: ClassVar[str] = "Varpulis VPL"
    identifier: ClassVar[str] = "varpulis"
    formats: ClassVar[dict[str, str]] = {
        "default": "A VPL program, one stream per rule, runnable with `varpulis simulate`",
        "vejas": "A VPL program for a Vejas detect unit: log sources and alerts on the NATS bus",
    }
    requires_pipeline: ClassVar[bool] = False
    correlation_methods: ClassVar[dict[str, str]] = {
        "default": "Native VPL: a pattern for temporal rules, a windowed aggregate for counts",
    }
    default_correlation_method: ClassVar[str] = "default"
    # The correlation needs each referenced rule converted whole (its event
    # type, its name), not only its condition.
    finalize_correlation_subqueries: ClassVar[bool] = True

    precedence: ClassVar[tuple[type[ConditionItem], type[ConditionItem], type[ConditionItem]]] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    group_expression: ClassVar[str] = "({expr})"
    token_separator: str = " "
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = "and"
    not_token: ClassVar[str] = "not"
    eq_token: ClassVar[str] = " == "

    wildcard_multi: ClassVar[str] = "*"
    wildcard_single: ClassVar[str] = "?"
    str_quote: ClassVar[str] = "'"

    field_null_expression: ClassVar[str] = "is_null({field})"
    field_exists_expression: ClassVar[str] = "not is_null({field})"
    field_not_exists_expression: ClassVar[str] = "is_null({field})"
    # A number logged as a text is compared as the number it writes.
    compare_op_expression: ClassVar[str] = "to_float({field}) {operator} {value}"
    compare_operators: ClassVar[dict[CompareOperators, str]] = {
        CompareOperators.LT: "<",
        CompareOperators.LTE: "<=",
        CompareOperators.GT: ">",
        CompareOperators.GTE: ">=",
    }
    field_equals_field_expression: ClassVar[str] = "{field1} == {field2}"
    field_equals_field_startswith_expression: ClassVar[str] = "starts_with({field1}, {field2})"
    field_equals_field_endswith_expression: ClassVar[str] = "ends_with({field1}, {field2})"
    field_equals_field_contains_expression: ClassVar[str] = "contains({field1}, {field2})"
    field_equals_field_escaping_quoting: tuple[bool, bool] = (True, True)

    # A list of plain values is one `in`; with wildcards, an `or`.
    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = False
    # Keyword searches (a value with no field) have no equivalent: an event
    # has no "all fields" string to search.
    unbound_value_str_expression: ClassVar[str | None] = None
    unbound_value_num_expression: ClassVar[str | None] = None
    unbound_value_re_expression: ClassVar[str | None] = None

    def __init__(self, processing_pipeline=None, collect_errors: bool = False, **backend_options: Any):
        super().__init__(processing_pipeline, collect_errors, **backend_options)
        self._current: VplRule | None = None
        self.out_of_order = self._duration(backend_options.get("out_of_order", "1h"))

    @staticmethod
    def _duration(value: Any) -> str | None:
        """The `out_of_order` option: how long what was read is kept for a log that is late, `None` for `0`."""
        text = str(value)
        if text == "0":
            return None
        if not re.fullmatch(r"[1-9][0-9]*(ms|s|m|h|d)", text):
            raise SigmaConfigurationError(
                f"-O out_of_order={text} is not accepted: give a duration, a whole number followed by "
                "ms, s, m, h or d (30m, 1h, 4h), or 0 for no watermark"
            )
        return text

    def convert(self, rule_collection, output_format=None, correlation_method=None, callback=None):
        # pySigma resolves the references and sorts again; a list already in
        # reference order is one ascending run to its sort, so it stays.
        rule_collection.resolve_rule_references()
        rule_collection.rules = referenced_first(rule_collection.rules)
        return super().convert(rule_collection, output_format, correlation_method, callback)

    def convert_rule(self, *args: Any, **options: Any) -> list[VplRule]:
        # One stream per rule, whatever the number of its conditions.
        return list(dict.fromkeys(super().convert_rule(*args, **options)))

    # --- fields ------------------------------------------------------------

    def escape_and_quote_field(self, field_name: str) -> str:
        return self._field(field_name)

    def _field(self, name: str) -> str:
        """`vpl_field`, except that with `-O dots=flat` a dotted name is one
        flat key (Zeek's JSON writes `id.orig_h` that way), read whole
        between backticks."""
        if str(self.backend_options.get("dots", "nested")) == "flat" and "." in name:
            if "`" in name or "\n" in name:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"field '{name}' cannot be written in VPL: rename it with a processing pipeline"
                )
            return f"`{name}`"
        return vpl_field(name)

    # --- lists -------------------------------------------------------------

    #: The engine nests 256 operators, and each `or` of a chain is one more: a
    #: longer list is an `or` of groups between parentheses, and so is a list of
    #: lists.
    longest_chain: ClassVar[int] = 16

    def compare_precedence(self, outer: Any, inner: Any) -> bool:
        a_list_in_a_list = isinstance(outer, ConditionOR) and isinstance(inner, ConditionOR)
        return not a_list_in_a_list and super().compare_precedence(outer, inner)

    def convert_condition(self, cond: Any, state: ConversionState) -> Any:
        if isinstance(cond, (ConditionAND, ConditionOR, ConditionNOT)):
            cond = type(cond)([self._spelled_out(arg) for arg in cond.args], cond.source)
        return super().convert_condition(self._spelled_out(cond), state)

    @staticmethod
    def _spelled_out(cond: Any) -> Any:
        """A value that stands for several, the prefixes of a network or what
        `|windash` gives, as the `or` of them: it gets the parentheses that an
        `or` needs in an `and` or after a `not`."""
        value = getattr(cond, "value", None)
        if isinstance(value, SigmaCIDRExpression):
            values = [SigmaString(prefix) for prefix in value.expand()]
        elif isinstance(value, SigmaExpansion):
            values = value.values
        else:
            return cond
        if isinstance(cond, ConditionFieldEqualsValueExpression):
            tests = [ConditionFieldEqualsValueExpression(cond.field, v) for v in values]
        else:
            tests = [ConditionValueExpression(v) for v in values]
        return ConditionOR(tests, cond.source) if len(tests) > 1 else tests[0]

    def convert_condition_or(self, cond: ConditionOR, state: ConversionState) -> Any:
        return self._chain(super().convert_condition_or, cond, state)

    def convert_condition_and(self, cond: ConditionAND, state: ConversionState) -> Any:
        return self._chain(super().convert_condition_and, cond, state)

    def _chain(self, convert: Any, cond: ConditionOR | ConditionAND, state: ConversionState) -> Any:
        n = self.longest_chain
        if len(cond.args) <= n:
            return convert(cond, state)
        word = self.or_token if isinstance(cond, ConditionOR) else self.and_token
        groups = [convert(type(cond)(cond.args[i : i + n]), state) for i in range(0, len(cond.args), n)]
        while len(groups) > 1:
            groups = [f" {word} ".join(f"({g})" for g in groups[i : i + n]) for i in range(0, len(groups), n)]
        return groups[0]

    def decide_convert_condition_as_in_expression(self, cond: ConditionOR | ConditionAND, state: ConversionState) -> bool:
        return super().decide_convert_condition_as_in_expression(cond, state) and not any(
            isinstance(arg.value, SigmaTimestampPart)
            or isinstance(arg.value, SigmaString)
            and arg.value.contains_placeholder()
            for arg in cond.args
        )

    def convert_condition_as_in_expression(self, cond: ConditionOR | ConditionAND, state: ConversionState) -> str:
        return self._equals(self.escape_and_quote_field(cond.args[0].field), [arg.value for arg in cond.args])

    @staticmethod
    def _equals(field_name: str, values: list[SigmaString | SigmaNumber | SigmaBool]) -> str:
        """The field is one of the values. A number or a boolean is found whether
        the event carries it as such or as a text, however the rule wrote it:
        one shipper writes `4624`, another `"4624"`."""
        found: dict[str, dict[str, None]] = {}
        for value in values:
            cased = isinstance(value, SigmaCasedString)
            if isinstance(value, SigmaString):
                text = "".join(part for part in value.iter_parts() if isinstance(part, str))
                text = text if cased else text.lower()
                number = (float(text) if "." in text else int(text)) if NUMBER_TEXT.fullmatch(text) else None
            else:
                number = value.number if isinstance(value, SigmaNumber) else None
                text = str(value).lower()
            if number is None:
                subject = field_name if cased else f"lower({field_name})"
                if text in ("true", "false") and not cased:
                    subject = f"lower(to_string({field_name}))"
                written = [vpl_str(text)]
            elif number % 1 or (isinstance(number, int) and abs(number) > 2**53):
                # `to_float` does not tell 6.1 from 6.10, nor a long number from the next one.
                subject, written = field_name, [vpl_number(number), vpl_str(text)]
            else:
                subject, written = f"to_float({field_name})", [vpl_number(number)]
            found.setdefault(subject, {}).update(dict.fromkeys(written))
        return " or ".join(
            f"{subject} == {next(iter(among))}" if len(among) == 1 else f"{subject} in [{', '.join(among)}]"
            for subject, among in found.items()
        )

    # --- string values -----------------------------------------------------

    def _string_match(self, field_name: str, value: SigmaString, cased: bool) -> str:
        if not cased:
            value = value.lower()
        parts = []
        for part in value.iter_parts():
            # `**` matches what `*` matches: collapse, so the shape stays simple.
            if part == SpecialChars.WILDCARD_MULTI and parts and parts[-1] == SpecialChars.WILDCARD_MULTI:
                continue
            parts.append(part)
            if isinstance(part, Placeholder):
                raise SigmaPlaceholderError(
                    f"the placeholder %{part.name}% has no value: give it one with a processing pipeline"
                )
        specials = [p for p in parts if not isinstance(p, str)]

        if not specials:
            return self._equals(field_name, [value])
        if re.fullmatch("[0-9]+", "".join(p for p in parts if isinstance(p, str))):
            # The event may carry them as a number.
            field_name, cased = f"to_string({field_name})", True
        subject = field_name if cased else f"lower({field_name})"
        if all(p == SpecialChars.WILDCARD_MULTI for p in specials):
            shape = tuple("*" if p == SpecialChars.WILDCARD_MULTI else "s" for p in parts)
            if shape == ("*",) or shape == ("*", "*"):
                return f"not is_null({field_name})"
            if shape == ("s", "*"):
                return f"starts_with({subject}, {vpl_str(parts[0])})"
            if shape == ("*", "s"):
                return f"ends_with({subject}, {vpl_str(parts[1])})"
            if shape == ("*", "s", "*"):
                return f"contains({subject}, {vpl_str(parts[1])})"
        # Any other shape of wildcards: an anchored regex over the raw field.
        pattern = []
        for p in parts:
            if isinstance(p, str):
                pattern.append(re_escape(p))
            elif p == SpecialChars.WILDCARD_MULTI:
                pattern.append(".*")
            else:
                pattern.append(".")
        flags = "(?s)" if cased else "(?is)"
        return f"regex_match({field_name}, {vpl_str(flags + '^' + ''.join(pattern) + '$')})"

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return self._string_match(self.escape_and_quote_field(cond.field), cond.value, cased=False)

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return self._string_match(self.escape_and_quote_field(cond.field), cond.value, cased=True)

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        regex: SigmaRegularExpression = cond.value
        pattern = str(regex.regexp)
        for check, what in _UNSUPPORTED_RE:
            if check.search(pattern):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"the regular expression uses {what}, which the Varpulis regex engine "
                    f"(Rust regex, linear time) does not support: {pattern}"
                )
        flag_letters = {
            SigmaRegularExpressionFlag.IGNORECASE: "i",
            SigmaRegularExpressionFlag.MULTILINE: "m",
            SigmaRegularExpressionFlag.DOTALL: "s",
        }
        flags = "".join(sorted(flag_letters[f] for f in regex.flags))
        prefix = f"(?{flags})" if flags else ""
        return f"regex_match({self.escape_and_quote_field(cond.field)}, {vpl_str(prefix + pattern)})"

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return self._equals(self.escape_and_quote_field(cond.field), [cond.value])

    convert_condition_field_eq_val_bool = convert_condition_field_eq_val_num

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        value: SigmaCompareExpression = cond.value
        return self.compare_op_expression.format(
            field=self.escape_and_quote_field(cond.field),
            operator=self.compare_operators[value.op],
            value=vpl_number(value.number.number),
        )

    def convert_condition_field_eq_val_timestamp_part(self, cond: Any, state: ConversionState) -> str:
        raise SigmaFeatureNotSupportedByBackendError("a part of a timestamp (`|hour`, `|day`...) cannot be read in VPL")

    def _keyword_field(self) -> str:
        name = self.backend_options.get("keyword_field")
        if not name:
            raise SigmaFeatureNotSupportedByBackendError(
                "keyword detection (a value with no field): an event has no text of all its "
                "fields to search; name the field that holds the log line with "
                "-O keyword_field=message"
            )
        return str(name)

    def convert_condition_val_str(self, cond: Any, state: ConversionState) -> str:
        # A keyword matches anywhere in the line, as Sigma specifies.
        wildcard = SigmaString("*")
        return self._string_match(self._field(self._keyword_field()), wildcard + cond.value + wildcard, cased=False)

    def convert_condition_val_num(self, cond: Any, state: ConversionState) -> str:
        return f"contains(to_string({self._field(self._keyword_field())}), {vpl_str(str(cond.value))})"

    def convert_condition_val_re(self, cond: Any, state: ConversionState) -> str:
        line = ConditionFieldEqualsValueExpression(self._keyword_field(), cond.value)
        return self.convert_condition_field_eq_val_re(line, state)

    # --- one rule ----------------------------------------------------------

    def _event_types(self, rule: SigmaRule) -> list[str]:
        forced = self.backend_options.get("event_type")
        return [str(forced)] if forced else event_types_for(rule)

    @staticmethod
    def _mitre(rule: SigmaRule | SigmaCorrelationRule) -> list[str]:
        return [
            str(t.name).upper()
            for t in rule.tags
            if t.namespace == "attack" and re.fullmatch(r"t\d{4}(\.\d{3})?", str(t.name))
        ]

    @staticmethod
    def _detection_fields(rule: SigmaRule) -> list[str]:
        seen: dict[str, None] = {}

        def walk(item: Any) -> None:
            if isinstance(item, ConditionFieldEqualsValueExpression):
                seen.setdefault(item.field, None)
            for arg in getattr(item, "args", []) or []:
                walk(arg)

        for cond in rule.detection.parsed_condition:
            walk(cond.parsed)
        for f in rule.fields or []:
            seen.setdefault(f, None)
        return [f for f in seen if f and "`" not in f and "\n" not in f]

    def finalize_query_default(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> VplRule:
        if index and self._current and self._current.rule is rule:
            # The rule matches when any of its conditions does.
            self._current.conditions.append(query)
            return self._current
        event_types = self._event_types(rule)
        event_id = channel_event_id(rule)
        self._current = VplRule(
            rule=rule,
            event_types=event_types,
            conditions=[query],
            fields=list(dict.fromkeys(self._detection_fields(rule) + context_fields(event_types))),
            channel=None if event_id is None else self._equals("EventID", [SigmaNumber(event_id)]),
        )
        return self._current

    finalize_query_vejas = finalize_query_default

    # --- correlations ------------------------------------------------------

    def convert_correlation_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str | None = None,
        callback: Any = None,
    ) -> list[VplCorrelation]:
        try:
            result = [self._correlation(rule, method or self.default_correlation_method)]
        except SigmaError as e:
            if self.collect_errors:
                self.errors.append((rule, e))
                return []
            raise
        # A correlation over this one reads its conversion, as over a rule.
        rule.set_conversion_result(result)
        return result if rule._output else []

    def _correlation(self, rule: SigmaCorrelationRule, method: str) -> VplCorrelation:
        """The rule and what it refers to, or why it does not convert."""

        def refuse(why: str) -> SigmaFeatureNotSupportedByBackendError:
            return SigmaFeatureNotSupportedByBackendError(f"correlation '{rule.title}': {why}")

        if method not in self.correlation_methods:
            raise refuse(f"the correlation method '{method}' is not supported by the Varpulis backend")
        self.last_processing_pipeline.apply(rule)
        condition = rule.condition
        if getattr(condition, "op", None) is None:
            raise refuse("a condition that combines rules (`a and not b`) is not supported, only one on their number")
        names = [reference.reference for reference in rule.rules]
        if not names:
            raise refuse("it refers to no rule")
        if rule.type != SigmaCorrelationType.TEMPORAL_ORDERED and len(set(names)) < len(names):
            raise refuse("it names the same rule twice")
        correlation = VplCorrelation(rule, [])
        for reference in rule.rules:
            try:
                converted = reference.rule.get_conversion_result()
            except SigmaConversionError:
                converted = None
            if not converted:
                raise refuse(f"the rule '{reference.reference}' did not convert")
            correlation.rules.append(converted[0])

        if rule.type in TEMPORAL:
            if rule.type == SigmaCorrelationType.TEMPORAL_ORDERED and not correlation.everything:
                raise refuse("`temporal_ordered` asks for all its rules, in their order; for some of them, use `temporal`")
        elif rule.type != SigmaCorrelationType.EVENT_COUNT and not correlation.measured:
            raise refuse(f"a {rule.type.name.lower()} needs the `field` it is about in its condition")
        elif rule.type != SigmaCorrelationType.VALUE_COUNT and len(correlation.measured) > 1:
            raise refuse(f"a {rule.type.name.lower()} is about one `field`, not {len(correlation.measured)}")
        percentile = condition.percentile if rule.type == SigmaCorrelationType.VALUE_PERCENTILE else 0
        if percentile is None or not 0 <= percentile <= 100:
            raise refuse("a value_percentile needs the `percentile` (0 to 100) in its condition")
        if not correlation.possible:
            raise refuse(
                f"its condition, {condition.op.name.lower()} {condition.count}, never holds: a group is looked at "
                "from its first event on, so a count is at least 1"
                + (f" and at most {len(names)}, the number of rules" if rule.type in TEMPORAL else "")
            )
        for i, referenced in enumerate(correlation.rules):
            if isinstance(referenced, VplCorrelation):
                for name in correlation.group + correlation.measured:
                    if correlation.named_in(i, name) not in referenced.group:
                        raise refuse(
                            f"it reads the field '{correlation.named_in(i, name)}' of '{names[i]}', a correlation, "
                            f"which has no other fields than its group-by ({', '.join(referenced.group) or 'none'})"
                        )
        return correlation

    # --- the program -------------------------------------------------------

    def finalize_output_default(self, queries: list[Any]) -> str:
        return Program(self, queries).text()

    def finalize_output_vejas(self, queries: list[Any]) -> str:
        return Program(self, queries, vejas=True).text()


# ---------------------------------------------------------------------------
# The program
# ---------------------------------------------------------------------------


def operation(name: str, fields: dict[str, str], lines: bool = False) -> str:
    """`.select(a: x, b: y)`, one field per line when there are many."""
    named = [f"{name}: {value}" for name, value in fields.items()]
    text = f".{name}({', '.join(named)})"
    return text if len(text) <= 100 and not lines else f".{name}(\n        " + ",\n        ".join(named) + "\n    )"


def where_all(tests: list[str]) -> str:
    """The condition of a step, when it has one."""
    return f" where {' and '.join(tests)}" if tests else ""


class Program:
    """A whole collection written as VPL.

    The names are given here, where it is known which event types are read,
    which rules correlations refer to, and which of those raise alerts of
    their own. What a correlation reads and what raises an alert is one stream,
    or two for a rule that does both: `NameEvents`, and `Name` that reads it.

    A correlation compares the events of its rules by their `key`: the fields
    of the group-by, as each rule calls them. An event that has no value for one
    of them belongs to no group.
    """

    def __init__(self, backend: VarpulisBackend, queries: list[Any], vejas: bool = False):
        self.backend = backend
        items: dict[VplRule | VplCorrelation, None] = {}

        def add(item: VplRule | VplCorrelation) -> None:
            for referenced in getattr(item, "rules", []):
                add(referenced)
            items.setdefault(item)

        for query in queries:
            add(query)
        self.rules = [i for i in items if isinstance(i, VplRule)]
        self.correlations = [i for i in items if isinstance(i, VplCorrelation)]
        self.readers = {i: [c for c in self.correlations if i in c.rules] for i in items}

        event_types = sorted({t for r in self.rules for t in r.event_types})
        self.sources = {t: f"{t}Source" if vejas else t for t in event_types}
        self.names = {*event_types, *self.sources.values()}
        for item in (*self.rules, *self.correlations):
            item.name = self.named(camel(item.rule.name or item.rule.title or "SigmaRule"))
        #: The stream where a correlation reads each rule: every one of its events,
        #: or each event that reaches a count.
        self.events: dict[VplRule | VplCorrelation, str] = {}
        self.reached: dict[VplRule | VplCorrelation, str] = {}

        self.out = ["# Converted from Sigma by pySigma-backend-varpulis."]
        self.alert_to: list[str] = []
        self.heading = ""
        if vejas:
            options = backend.backend_options
            self.alert_to = [f".to(Bus, topic: {vpl_str(str(options.get('alert_subject', 'alerts.sigma')))})"]
            self.out.append('\nconnector Bus = nats (\n    url: "ignored-by-vejas: the bus is NATS_URL"\n)')
            for t in event_types:
                topic = vpl_str(f"{options.get('subject_prefix', 'logs')}.{t}")
                self.write(f"stream {self.sources[t]} = {t}", f".from(Bus, topic: {topic})")
        # Rules over the same event types read one `merge()`, so that an event is the same one for all of them.
        self.merged: dict[tuple[str, ...], str] = {}
        for rule in self.rules:
            types = tuple(rule.event_types)
            if len(types) > 1 and types not in self.merged:
                lines = [f"merge({', '.join(self.sources[t] for t in types)})"]
                shared = sum(r.event_types == rule.event_types for r in self.rules) > 1
                logs = rule.rule.logsource
                name = camel(logs.product, logs.category or f"{logs.service}-events")
                self.merged[types] = self.stream(name, lines) if shared else lines[0]

    def text(self) -> str:
        for item in (*self.rules, *self.correlations):
            level = f"level {item.rule.level.name.lower()}" if item.rule.level else None
            about = " ".join(str(x) for x in (item.rule.id, level) if x)
            self.heading = f"# {self.title(item)}\n" + (f"# sigma {about}\n" if about else "")
            self.rule(item) if isinstance(item, VplRule) else self.correlation(item)
        return "\n".join(self.out) + "\n"

    # --- writing -----------------------------------------------------------

    def named(self, wanted: str) -> str:
        return unique(wanted, self.names)

    def write(self, *lines: str) -> None:
        self.out.append("\n" + self.heading + "\n    ".join(lines))
        self.heading = ""

    def stream(self, wanted: str, lines: list[str]) -> str:
        """The name of a stream made of these lines: a new one, unless they only name one."""
        if len(lines) == 1 and VPL_IDENTIFIER.match(lines[0]):
            return lines[0]
        name = self.named(wanted)
        self.write(f"stream {name} = {lines[0]}", *lines[1:])
        return name

    @staticmethod
    def title(item: VplRule | VplCorrelation) -> str:
        return " ".join((item.rule.title or "").split())

    def alerts(self, item: VplRule | VplCorrelation) -> bool:
        """A rule that correlations refer to raises alerts when one of them says `generate: true`."""
        readers = self.readers[item]
        return not readers or any(c.rule.generate for c in readers)

    def finish(
        self,
        item: VplRule | VplCorrelation,
        lines: list[str],
        shown: dict[str, str],
        read: bool,
        kept: dict[str, str] | None = None,
    ) -> None:
        """The stream that correlations read, which holds what is `kept` (the events as they are, for a rule),
        and the one that raises the alerts, which says what is `shown`."""
        alerts = self.alerts(item)
        if read:
            if kept is not None:
                lines = [*lines, operation("select", kept)]
            name = self.events[item] = self.named(f"{item.name}Events") if alerts else item.name
            self.write(f"stream {name} = {lines[0]}", *lines[1:])
            lines = [name]
            shown = shown if kept is None else {field: field for field in shown}
        if alerts:
            rule, mitre = item.rule, self.backend._mitre(item.rule)
            alert = {"rule": vpl_str(self.title(item))}
            if rule.id:
                alert["sigma_id"] = vpl_str(str(rule.id))
            if rule.level:
                alert["level"] = vpl_str(rule.level.name.lower())
            if mitre:
                alert["mitre"] = vpl_str(",".join(mitre))
            emit = operation("emit", {**alert, **shown}, lines=True)
            self.write(f"stream {item.name} = {lines[0]}", *lines[1:], emit, *self.alert_to)

    # --- one rule ----------------------------------------------------------

    def rule(self, rule: VplRule) -> None:
        source = self.merged.get(tuple(rule.event_types)) or self.sources[rule.event_types[0]]
        taken = set(ALERT_NAMES)
        shown = {unique(vpl_key(f), taken, "_"): self.backend._field(f) for f in rule.fields}
        self.finish(rule, [source, f".where({rule.where})"], shown, read=bool(self.readers[rule]))
        if rule in self.events:
            self.reached[rule] = self.events[rule]

    # --- what correlations read --------------------------------------------

    def field(self, c: VplCorrelation, i: int, name: str) -> str:
        """A field of the correlation as the events of its rule at place `i` hold it."""
        item, name = c.rules[i], c.named_in(i, name)
        return item.keys[name] if isinstance(item, VplCorrelation) else self.backend._field(name)

    def key(self, c: VplCorrelation, i: int) -> list[str]:
        return [self.field(c, i, name) for name in c.group]

    def events_of(self, c: VplCorrelation, i: int, more: dict[str, str], tests: list[str]) -> list[str]:
        """The events of the rule at place `i`, reduced to their `key` and what else the correlation takes from them."""
        item, key = c.rules[i], self.key(c, i)
        if isinstance(item, VplRule):
            tests = [f"{k} is not null" for k in key] + tests
        select = {"key": key[0] if len(key) == 1 else f"[{', '.join(key)}]"} if key else {}
        select |= more
        return [
            (self.events if c.windowed else self.reached)[item],
            *([f".where({' and '.join(tests)})"] if tests else []),
            *([operation("select", select)] if select else []),
        ]

    @staticmethod
    def keys_of(c: VplCorrelation, event: str = "") -> dict[str, str]:
        """The group-by fields, under their names in the alert, read from the `key` of an event."""
        parts = [f"{event}key"] if len(c.keys) == 1 else [f"{event}key[{i}]" for i in range(len(c.keys))]
        return dict(zip(c.keys.values(), parts))

    # --- correlations ------------------------------------------------------

    def correlation(self, c: VplCorrelation) -> None:
        what = "rules" if c.rule.type in TEMPORAL else "count"
        taken = {*ALERT_NAMES, *([what, "first_seen", "last_seen"] if c.windowed else [])}
        c.keys = {name: unique(vpl_key(name), taken, "_") for name in c.group}
        readers = self.readers[c]
        if not c.windowed:
            in_order = c.rule.type == SigmaCorrelationType.TEMPORAL_ORDERED and not any(r.late for r in c.rules)
            lines, shown = (self.sequence if in_order else self.together)(c, taken)
            self.finish(c, lines, shown, bool(readers), shown)
            self.reached[c] = self.events.get(c, "")
            return

        counted = self.counted(c)
        # A temporal correlation reads a count at the event that reaches it when that can be told, and the others
        # at the end of their window.
        by_steps = [r for r in readers if c.steps and not r.windowed]
        by_window = [r for r in readers if r not in by_steps]
        if by_steps:
            counted = [self.stream(f"{c.name}Counted", counted)]
            lines = self.steps(c, counted[0])
            name = f"{c.name}Reached" if by_window or self.alerts(c) else None
            self.reached[c] = self.named(name) if name else c.name
            self.write(f"stream {self.reached[c]} = {lines[0]}", *lines[1:])
        if by_window or self.alerts(c):
            shown = {**self.keys_of(c), what: what}
            times = {}
            if any(not r.windowed for r in by_window):
                times = {"first_seen": "first(timestamp)", "last_seen": "last(timestamp)"}
            lines = self.window(c, counted, what, times)
            self.finish(c, lines, shown, bool(by_window), {**shown, **{t: t for t in times}})
            self.reached.setdefault(c, self.events.get(c, ""))

    def window(self, c: VplCorrelation, counted: list[str], what: str, times: dict[str, str]) -> list[str]:
        """The value of an aggregate per group, in windows of the timespan."""
        condition = c.rule.condition
        percentile = (condition.percentile or 0) / 100
        aggregate = AGGREGATES[c.rule.type].format(percentile=percentile)
        by_key = {"key": "last(key)"} if c.keys else {}
        return [
            *counted,
            *([".partition_by(key)"] if c.keys else []),
            f".window({self.timespan(c)})",
            operation("aggregate", {**by_key, what: aggregate, **times}),
            f".where({what} {OPERATORS[condition.op][0]} {vpl_number(condition.count)})",
        ]

    def counted(self, c: VplCorrelation) -> list[str]:
        """The events a count reads, those of all its rules, with the `value` each brings."""
        kind, measured = c.rule.type, c.measured
        parts = []
        # An event of several rules counts once: the rules that read more event types go first, so that the others
        # leave out what those have taken.
        order = sorted(range(len(c.rules)), key=lambda i: -len(c.rules[i].event_types))
        for place, i in enumerate(order):
            fields = [self.field(c, i, name) for name in measured]
            more, tests = {}, []
            if kind in TEMPORAL:
                more = {"value": vpl_str(c.rules[i].name)}
            elif kind == SigmaCorrelationType.VALUE_COUNT:
                more = {"value": fields[0] if len(fields) == 1 else f"[{', '.join(fields)}]"}
                tests = [f"{f} is not null" for f in fields] if isinstance(c.rules[i], VplRule) else []
            elif fields:
                more = {"value": f"to_float({fields[0]})"}
                tests = [f"to_float({fields[0]}) is not null"]
            if kind not in (*TEMPORAL, SigmaCorrelationType.VALUE_COUNT):
                tests += [f"not ({w})" for j in order[:place] if (w := self.taken_by(c, j, i))]
            parts.append((c.rules[i].name, self.events_of(c, i, more, tests)))
        if len(parts) == 1:
            return parts[0][1]
        return [f"merge({', '.join(self.stream(f'{c.name}_{name}', lines) for name, lines in parts)})"]

    def taken_by(self, c: VplCorrelation, j: int, i: int) -> str | None:
        """The test that the rule at place `j` counts an event, in the same group, that the rule at place `i` matches too."""
        first, second = c.rules[j], c.rules[i]
        if not second.event_types or not set(second.event_types) <= set(first.event_types):
            return None
        tests = [f"{a} == {b}" for a, b in zip(self.key(c, j), self.key(c, i)) if a != b]
        for name in c.measured:
            if self.field(c, j, name) != self.field(c, i, name):
                tests.append(f"to_float({self.field(c, j, name)}) is not null")
        return " and ".join([f"({first.where})", *tests]) if tests else first.where

    def steps(self, c: VplCorrelation, counted: str) -> list[str]:
        """A count of at least N as a sequence of N events, or of N events with values that differ."""
        distinct = c.rule.type == SigmaCorrelationType.VALUE_COUNT
        steps = [f"{counted} as e1"]
        for n in range(2, c.steps + 1):
            other = " and ".join(f"value != e{k}.value" for k in range(1, n))
            steps.append(f"{counted} where {other} as e{n}" if distinct else counted)
        pattern = self.pattern(c, "->", steps, self.timespan(c))
        # Of the groups of values that one event completes, the one that began last. In a plain count, an event
        # completes one group at most.
        closest = [".latest()"] if distinct else []
        return [pattern, *closest, *self.watermark(), operation("select", self.keys_of(c, "e1.") or {"count": str(c.steps)})]

    def sequence(self, c: VplCorrelation, taken: set[str]) -> tuple[list[str], dict[str, str]]:
        """The rules in their order, on their events as they are: one event takes one step."""
        letters = self.letters(c)
        keys = [self.key(c, i) for i in range(len(c.rules))]
        steps, shown = [], {name: f"a.{k}" for name, k in zip(c.keys.values(), keys[0])}
        for i, (item, letter) in enumerate(zip(c.rules, letters)):
            if i == 0:
                tests = [f"{k} is not null" for k in keys[0]] if isinstance(item, VplRule) else []
            else:
                tests = [f"{k} == a.{first}" for k, first in zip(keys[i], keys[0])]
                before = c.rules[i - 1]
                if self.overlap(before, item) and before.event_types != item.event_types:
                    # `merge()` makes a copy of the event, which is then not the same one for both rules. (The
                    # `where` of a step takes no list, unless it is in the arguments of a function.)
                    tests.append(f"not (timestamp == {letters[i - 1]}.timestamp and coalesce({before.where}, false))")
            steps.append(f"{self.reached[item]}{where_all(tests)} as {letter}")
            shown |= {name: f"{letter}.{f}" for name, f in self.shown(item, taken).items()}
        # The equalities make the group; the partition keeps the groups apart, which is faster.
        shared = [k for k, *others in zip(*keys) if set(others) <= {k} and ("." not in k or k[0] == "`")]
        lines = [steps[0], *(f"-> {step}" for step in steps[1:]), f".within({self.timespan(c)})"]
        lines += [f".partition_by({shared[0]})"] if shared else []
        # One match for each event that ends a sequence, the one that began last.
        return [*lines, ".latest()", *self.watermark()], shown

    def together(self, c: VplCorrelation, taken: set[str]) -> tuple[list[str], dict[str, str]]:
        """The rules in any order. One event may stand for several of them."""
        letters, names = self.letters(c), []
        late = [r.late for r in c.rules]
        shown = self.keys_of(c, "a.")
        for i, item in enumerate(c.rules):
            fields = self.shown(item, taken)
            shown |= {name: f"{letters[i]}.{name}" for name in fields}
            times = {"first_seen": "first_seen", "last_seen": "last_seen"} if late[i] else {}
            names.append(self.stream(f"{c.name}_{item.name}", self.events_of(c, i, {**fields, **times}, [])))
        if any(late):
            # No `.latest()`: each event of the other rules has its alert.
            return [self.near(c, names, letters, late), *self.watermark()], shown
        operands = [f"{name} as {letter}" for name, letter in zip(names, letters)]
        # One match for each event that ends a group, the one that began last.
        return [self.pattern(c, "and", operands, self.timespan(c)), ".latest()", *self.watermark()], shown

    def near(self, c: VplCorrelation, names: list[str], letters: list[str], late: list[bool]) -> str:
        """The rules by the times of what they saw, when one of them is a count that is only known as its window
        ends: it comes after the events it is about, in a `temporal_ordered` too, and waits for them."""
        span, ordered = c.seconds * 1000, c.rule.type == SigmaCorrelationType.TEMPORAL_ORDERED
        operands: list[str] = []
        known: list[int] = []
        # Each operand reads those before it, and waits for them. The events go first: the first one of a rule is the
        # closest to a count that comes before them all, or after. In an order, a count can also stand between two
        # rules: the first event of the second may be from before it, so from that count on each rule waits its turn.
        between = next((i for i in range(len(names)) if ordered and late[i] and not all(late[:i])), len(names))
        for i in [*sorted(range(between), key=lambda i: late[i]), *range(between, len(names))]:

            def seen(j: int, time: str) -> str:
                return ("" if j == i else f"{letters[j]}.") + (time if late[j] else "timestamp")

            pairs = [(j, i) for j in known]
            if not ordered and not late[i]:
                # The first of a rule is the closest one in any order: only the count has to wait, with these tests too.
                pairs = []
            elif not ordered and not any(late[j] for j in known):
                pairs = list(combinations([*known, i], 2))
            tests = []
            for j, k in map(sorted, pairs):
                tests.append(f"{seen(k, 'first_seen')} - {seen(j, 'last_seen')} <= {span}")
                before, after = seen(j, "first_seen"), seen(k, "last_seen")
                tests.append(f"{before} <= {after}" if ordered else f"{before} - {after} <= {span}")
            operands.append(f"{names[i]}{where_all(tests)} as {letters[i]}")
            known.append(i)
        longest = max(r.seconds for r, is_late in zip(c.rules, late) if is_late)
        return self.pattern(c, "and", operands, f"{c.seconds + longest}s")

    def watermark(self) -> list[str]:
        """What a stream that reads a pattern keeps of it for a log that is late. It delays no alert."""
        duration = self.backend.out_of_order
        return [f".watermark(out_of_order: {duration})"] if duration else []

    @staticmethod
    def overlap(a: VplRule | VplCorrelation, b: VplRule | VplCorrelation) -> bool:
        """Whether one event can match both rules."""
        return a is not b and bool({*a.event_types} & {*b.event_types})

    def pattern(self, c: VplCorrelation, word: str, steps: list[str], within: str) -> str:
        name = self.named(f"{c.name}Pattern")
        lines = [f"pattern {name} = {steps[0]}", *(f"{word} {step}" for step in steps[1:]), f"within {within}"]
        self.write(*lines, *(["partition by key"] if c.keys else []))
        return name

    def shown(self, item: VplRule | VplCorrelation, taken: set[str]) -> dict[str, str]:
        """What the alert of a temporal correlation says of the event of one rule."""
        if isinstance(item, VplCorrelation):
            return {}
        fields = list(dict.fromkeys(context_fields(item.event_types) + item.fields))[:8]
        return {unique(vpl_key(f"{item.name}_{f}"), taken, "_"): self.backend._field(f) for f in fields}

    @staticmethod
    def letters(c: VplCorrelation) -> list[str]:
        return [chr(ord("a") + i) if i < 26 else f"e{i + 1}" for i in range(len(c.rules))]

    @staticmethod
    def timespan(c: VplCorrelation) -> str:
        spec = c.rule.timespan.spec
        return spec if re.fullmatch(r"\d+[smhd]", spec) else f"{c.seconds}s"
