"""How a Sigma correlation becomes a VPL sequence, pattern or windowed aggregate."""

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError, SigmaError

from sigma.backends.varpulis import VarpulisBackend

BASE = """
title: Outbound SMB connection
name: smb_connection
id: 2b0b2c3d-0000-4000-8000-000000000001
status: test
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationPort: 445
    condition: selection
---
title: Process started by services.exe
name: service_child
id: 2b0b2c3d-0000-4000-8000-000000000002
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\\services.exe'
    condition: selection
"""


def convert(*parts: str, output_format: str = "default", **options: str) -> str:
    return VarpulisBackend(**options).convert(SigmaCollection.from_yaml(BASE + "".join(parts)), output_format)


def correlation(body: str, title: str = "Correlated") -> str:
    return f"""---
title: {title}
name: {title.lower()}
status: test
correlation:
{body}
level: high
"""


TWO_RULES = "    rules:\n        - smb_connection\n        - service_child\n"
ONE_RULE = "    rules:\n        - smb_connection\n"


def test_temporal_ordered_is_a_sequence_within_the_timespan():
    program = convert(
        correlation("    type: temporal_ordered\n" + TWO_RULES + "    group-by:\n        - Computer\n    timespan: 2m")
    )
    # One match per process, with the last SMB connection before it.
    assert (
        "stream Correlated = SmbConnection where Computer is not null as a\n"
        "    -> ServiceChild where Computer == a.Computer as b\n"
        "    .within(2m)\n    .partition_by(Computer)\n    .latest()\n"
        "    .watermark(out_of_order: 1h)\n    .emit("
    ) in program
    assert "Computer: a.Computer" in program
    # The referenced rules are filters the sequence reads, not alerts of
    # their own (Sigma's `generate` defaults to false).
    assert "stream SmbConnection = SysmonNetworkConnect\n    .where(to_float(DestinationPort) == 445)\n\n" in program


def test_aliases_name_the_group_key_per_rule_and_drop_the_partition():
    program = convert(
        correlation(
            "    type: temporal_ordered\n" + TWO_RULES + "    group-by:\n        - host\n    timespan: 2m\n"
            "    aliases:\n        host:\n            smb_connection: DestinationHostname\n"
            "            service_child: Computer"
        )
    )
    assert "-> ServiceChild where Computer == a.DestinationHostname as b" in program
    assert ".partition_by(" not in program
    assert "host: a.DestinationHostname" in program


def test_temporal_is_the_rules_in_any_order():
    program = convert(
        correlation("    type: temporal\n" + TWO_RULES + "    group-by:\n        - Computer\n    timespan: 10m")
    )
    assert (
        "pattern CorrelatedPattern = Correlated_SmbConnection as a\n    and Correlated_ServiceChild as b\n"
        "    within 10m\n    partition by key\n"
    ) in program
    assert (
        "stream Correlated = CorrelatedPattern\n    .latest()\n    .watermark(out_of_order: 1h)\n    .emit("
    ) in program
    assert "Computer: a.key," in program


def test_a_temporal_on_the_number_of_its_rules_counts_those_seen_in_a_window():
    program = convert(
        correlation("    type: temporal\n" + TWO_RULES + "    timespan: 10m\n    condition:\n        gte: 1")
    )
    assert "stream Correlated_ServiceChild = ServiceChild\n    .select(value: 'ServiceChild')\n" in program
    assert (
        "stream Correlated = merge(Correlated_SmbConnection, Correlated_ServiceChild)\n    .window(10m)\n"
        "    .aggregate(rules: count_distinct(value))\n    .where(rules >= 1)\n"
    ) in program


def test_event_count_is_a_windowed_count_per_group():
    program = convert(
        correlation(
            "    type: event_count\n" + ONE_RULE + "    group-by:\n        - Computer\n        - User\n    timespan: 5m\n"
            "    condition:\n        gte: 10"
        )
    )
    assert (
        "stream Correlated = SmbConnection\n    .where(Computer is not null and User is not null)\n"
        "    .select(key: [Computer, User])\n    .partition_by(key)\n    .window(5m)\n"
        "    .aggregate(key: last(key), count: count())\n    .where(count >= 10)\n"
    ) in program
    assert "        Computer: key[0],\n        User: key[1],\n        count: count\n" in program


def test_a_count_over_several_rules_reads_the_events_of_each():
    program = convert(
        correlation(
            "    type: event_count\n" + TWO_RULES + "    group-by:\n        - host\n    timespan: 5m\n"
            "    condition:\n        gte: 10\n"
            "    aliases:\n        host:\n            service_child: Computer\n            smb_connection: SourceHostname"
        )
    )
    for rule, field in [("SmbConnection", "SourceHostname"), ("ServiceChild", "Computer")]:
        stream = f"stream Correlated_{rule} = {rule}\n    .where({field} is not null)\n    .select(key: {field})\n"
        assert stream in program
    assert (
        "stream Correlated = merge(Correlated_SmbConnection, Correlated_ServiceChild)\n    .partition_by(key)\n"
    ) in program


@pytest.mark.parametrize(
    "kind, value, aggregate",
    [
        ("value_count", "Bytes", "count_distinct(value)"),
        ("value_sum", "to_float(Bytes)", "sum(value)"),
        ("value_avg", "to_float(Bytes)", "avg(value)"),
        ("value_median", "to_float(Bytes)", "median(value)"),
        ("value_percentile", "to_float(Bytes)", "percentile(value, 0.95)"),
    ],
)
def test_a_value_is_measured_over_the_events_that_have_one(kind, value, aggregate):
    percentile = "        percentile: 95\n" if kind == "value_percentile" else ""
    program = convert(
        correlation(
            f"    type: {kind}\n" + ONE_RULE + "    timespan: 1h\n    condition:\n        field: Bytes\n        gt: 20\n" + percentile
        )
    )
    assert (
        f"stream Correlated = SmbConnection\n    .where({value} is not null)\n    .select(value: {value})\n"
        f"    .window(1h)\n    .aggregate(count: {aggregate})\n    .where(count > 20)\n"
    ) in program


def test_a_rule_that_a_correlation_reads_and_that_raises_alerts_is_two_streams():
    program = convert(
        correlation("    type: temporal_ordered\n" + TWO_RULES + "    timespan: 2m\n    generate: true")
    )
    assert "stream SmbConnectionEvents = SysmonNetworkConnect\n    .where(to_float(DestinationPort) == 445)\n" in program
    assert "stream SmbConnection = SmbConnectionEvents\n    .emit(\n        rule: 'Outbound SMB connection',\n" in program
    assert "stream Correlated = SmbConnectionEvents as a\n    -> ServiceChildEvents as b\n" in program


def test_a_correlation_ahead_of_the_rules_it_refers_to_still_converts():
    # A directory is read in the file system's order, and pySigma's sort (a
    # partial order) can leave a correlation ahead of its rules: the
    # conversion then failed with "Conversion result not available".
    text = BASE + correlation("    type: temporal_ordered\n" + TWO_RULES + "    timespan: 2m")
    rules = text.split("\n---\n")
    unrelated = rules[0].replace("smb_connection", "unrelated").replace("-000000000001", "-0000000000aa")
    program = VarpulisBackend().convert(
        SigmaCollection.from_yaml("\n---\n".join([rules[2], unrelated, rules[0], rules[1]]))
    )
    assert "stream Correlated = SmbConnection as a\n    -> ServiceChild as b\n" in program


OUTER = correlation(
    "    type: temporal_ordered\n    rules:\n        - inner\n        - service_child\n    timespan: 2m", "Outer"
)


def test_a_count_of_at_least_n_is_told_to_a_sequence_at_the_nth_event():
    inner = "    type: event_count\n" + ONE_RULE + "    timespan: 30s\n    condition:\n        gte: 3"
    program = convert(correlation(inner, "Inner"), OUTER)
    assert (
        "pattern InnerPattern = SmbConnection as e1\n    -> SmbConnection\n    -> SmbConnection\n    within 30s\n\n"
        "stream Inner = InnerPattern\n    .watermark(out_of_order: 1h)\n    .select(count: 3)\n"
    ) in program
    assert "stream Outer = Inner as a\n    -> ServiceChild as b\n    .within(2m)\n    .latest()\n    .watermark(out_of_order: 1h)\n" in program


def test_a_count_of_values_is_told_to_a_sequence_at_the_nth_value():
    inner = "    type: value_count\n" + ONE_RULE + "    timespan: 30s\n    condition:\n        field: DestinationIp\n        gt: 2"
    program = convert(correlation(inner, "Inner"), OUTER)
    assert (
        "pattern InnerPattern = InnerCounted as e1\n    -> InnerCounted where value != e1.value as e2\n"
        "    -> InnerCounted where value != e1.value and value != e2.value as e3\n    within 30s\n\n"
        "stream Inner = InnerPattern\n    .latest()\n    .watermark(out_of_order: 1h)\n    .select("
    ) in program


@pytest.mark.parametrize("condition", ["gte: 101", "lt: 3", "eq: 3"])
def test_the_other_counts_are_told_to_a_sequence_when_their_window_ends(condition):
    inner = "    type: event_count\n" + ONE_RULE + f"    timespan: 30s\n    condition:\n        {condition}"
    program = convert(correlation(inner, "Inner"), OUTER)
    assert (
        "stream Inner = SmbConnection\n    .window(30s)\n"
        "    .aggregate(count: count(), first_seen: first(timestamp), last_seen: last(timestamp))\n"
    ) in program
    # What follows the count can come before its window ends: the two are compared by the times of what they saw.
    assert (
        "pattern OuterPattern = Outer_ServiceChild as b\n"
        "    and Outer_Inner where b.timestamp - last_seen <= 120000 and first_seen <= b.timestamp as a\n    within 150s\n"
    ) in program


def test_a_correlation_reads_what_another_one_gives():
    inner = "    type: temporal\n" + TWO_RULES + "    group-by:\n        - Computer\n    timespan: 2m"
    outer = "    type: event_count\n    rules:\n        - inner\n    group-by:\n        - Computer\n    timespan: 1h\n    condition:\n        gte: 2"
    program = convert(correlation(inner, "Inner"), correlation(outer, "Outer"))
    assert "stream Outer = Inner\n    .select(key: Computer)\n    .partition_by(key)\n    .window(1h)\n" in program


REFUSED = {
    "a condition that combines rules": (
        "    type: temporal\n" + TWO_RULES + "    timespan: 2m\n    condition: smb_connection and not service_child",
        "combines rules",
    ),
    "the same rule twice": (
        "    type: temporal\n" + TWO_RULES + "        - service_child\n    timespan: 2m",
        "same rule twice",
    ),
    "a part of a sequence": (
        "    type: temporal_ordered\n" + TWO_RULES + "    timespan: 2m\n    condition:\n        gte: 1",
        "in their order",
    ),
    "a count of no event": (
        "    type: event_count\n" + ONE_RULE + "    timespan: 2m\n    condition:\n        eq: 0",
        "never holds",
    ),
    "more rules than it names": (
        "    type: temporal\n" + TWO_RULES + "    timespan: 2m\n    condition:\n        gt: 2",
        "never holds",
    ),
    "no rule": (
        "    type: event_count\n    rules: []\n    timespan: 2m\n    condition:\n        gte: 2",
        "refers to no rule",
    ),
    "a sum of two fields": (
        "    type: value_sum\n" + ONE_RULE + "    timespan: 2m\n    condition:\n        field: [sent, received]\n        gte: 2",
        "one `field`",
    ),
    "a percentile past 100": (
        "    type: value_percentile\n" + ONE_RULE + "    timespan: 2m\n    condition:\n        field: sent\n        percentile: 101\n        gte: 2",
        "0 to 100",
    ),
}


@pytest.mark.parametrize("body, why", REFUSED.values(), ids=REFUSED)
def test_what_a_program_cannot_say_is_refused_with_the_reason(body, why):
    with pytest.raises(SigmaError, match=why):
        convert(correlation(body))


def test_a_field_that_a_correlation_does_not_give_is_refused():
    inner = "    type: event_count\n" + ONE_RULE + "    group-by:\n        - Computer\n    timespan: 2m\n    condition:\n        gte: 2"
    outer = "    type: event_count\n    rules:\n        - inner\n    group-by:\n        - User\n    timespan: 1h\n    condition:\n        gte: 2"
    with pytest.raises(SigmaError, match="'User' of 'inner'"):
        convert(correlation(inner, "Inner"), correlation(outer, "Outer"))


#: A sequence, a group, a count of values and a near, each read by a correlation or alone.
EVERY_KIND = [
    correlation("    type: temporal_ordered\n" + TWO_RULES + "    timespan: 2m", "InOrder"),
    correlation("    type: temporal\n" + TWO_RULES + "    timespan: 2m", "AnyOrder"),
    correlation("    type: value_count\n" + ONE_RULE + "    timespan: 30s\n    condition:\n        field: DestinationIp\n        gt: 2", "Inner"),
    OUTER,
]


@pytest.mark.parametrize("output_format", ["default", "vejas"])
@pytest.mark.parametrize("options, duration", [({}, "1h"), ({"out_of_order": "30m"}, "30m"), ({"out_of_order": "4h"}, "4h"), ({"out_of_order": "0"}, None)])
def test_every_stream_that_reads_a_pattern_keeps_it_for_a_late_log_as_long_as_asked(output_format, options, duration):
    program = convert(*EVERY_KIND, output_format=output_format, **options)
    # InOrder and Outer are sequences; AnyOrder and Inner read a pattern.
    assert program.count(".latest()") == 4
    assert program.count(".watermark(") == (4 if duration else 0)
    assert program.count(f".watermark(out_of_order: {duration})") == (4 if duration else 0)
    assert ".not(" not in program


@pytest.mark.parametrize("value", ["", "1", "0s", "-1h", "1.5h", "1w", "1h30m", "1 h", "one hour", ["1h", "2h"]])
def test_an_out_of_order_that_is_not_a_duration_is_refused(value):
    with pytest.raises(SigmaConfigurationError, match="give a duration.*30m, 1h, 4h.*or 0 for no watermark"):
        VarpulisBackend(out_of_order=value)
