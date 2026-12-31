"""How a Sigma detection becomes a VPL `.where()`."""

import re

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from sigma.backends.varpulis import VarpulisBackend
from sigma.backends.varpulis.varpulis import SYSMON_EVENT_NAMES, SYSMON_EVENT_TYPES


def convert(yaml_text: str, **options) -> str:
    return VarpulisBackend(**options).convert(SigmaCollection.from_yaml(yaml_text))


def rule(detection: str, logsource: str = "category: process_creation\n    product: windows") -> str:
    return f"""
title: Test rule
id: 1b0b2c3d-0000-4000-8000-000000000001
status: test
logsource:
    {logsource}
detection:
{detection}
level: medium
"""


def where(yaml_text: str, **options) -> str:
    program = convert(yaml_text, **options)
    m = re.search(r"^    \.where\((.*)\)$", program, re.M)
    assert m, program
    return m.group(1)


def test_plain_value_is_compared_case_insensitively():
    assert where(rule("    sel:\n        Image: 'C:\\Windows\\PsExec.exe'\n    condition: sel")) == (
        "lower(Image) == 'c:\\windows\\psexec.exe'"
    )


def test_modifiers_become_string_functions():
    assert where(rule("    sel:\n        Image|endswith: '\\PsExec.exe'\n    condition: sel")) == (
        "ends_with(lower(Image), '\\psexec.exe')"
    )
    assert where(rule("    sel:\n        Image|startswith: 'C:\\Users\\'\n    condition: sel")) == (
        "starts_with(lower(Image), 'c:\\users\\')"
    )
    assert where(rule("    sel:\n        CommandLine|contains: ' -enc '\n    condition: sel")) == (
        "contains(lower(CommandLine), ' -enc ')"
    )


def test_a_value_may_end_in_a_backslash():
    # The case a double-quoted VPL string cannot express, and a raw
    # single-quoted one can.
    assert where(rule("    sel:\n        Image|contains: '\\AppData\\Local\\Temp\\'\n    condition: sel")) == (
        "contains(lower(Image), '\\appdata\\local\\temp\\')"
    )


def test_a_quote_in_a_value_is_doubled():
    assert where(rule("    sel:\n        CommandLine|contains: \"it's\"\n    condition: sel")) == (
        "contains(lower(CommandLine), 'it''s')"
    )


def test_inner_wildcards_become_an_anchored_regex():
    # In Sigma `\\*` is an escaped, literal asterisk; `x*` is the wildcard.
    assert where(rule("    sel:\n        Image: 'C:\\Users\\x*\\svc?.exe'\n    condition: sel")) == (
        "regex_match(Image, '(?is)^c:\\\\users\\\\x.*\\\\svc.\\.exe$')"
    )
    assert where(rule("    sel:\n        Image: 'C:\\*'\n    condition: sel")) == "lower(Image) == 'c:*'"


def test_a_lone_wildcard_means_the_field_is_there():
    assert where(rule("    sel:\n        Image: '*'\n    condition: sel")) == "not is_null(Image)"


def test_cased_values_are_not_lowered():
    assert where(rule("    sel:\n        Image|cased: 'PsExec.exe'\n    condition: sel")) == "Image == 'PsExec.exe'"
    assert where(rule("    sel:\n        Image|cased|endswith: '\\PsExec.exe'\n    condition: sel")) == (
        "ends_with(Image, '\\PsExec.exe')"
    )


def test_regular_expressions_keep_their_text_and_flags():
    assert where(rule("    sel:\n        CommandLine|re: '\\s-e(nc)?\\s'\n    condition: sel")) == (
        "regex_match(CommandLine, '\\s-e(nc)?\\s')"
    )
    assert where(rule("    sel:\n        CommandLine|re|i: 'invoke-\\w+'\n    condition: sel")) == (
        "regex_match(CommandLine, '(?i)invoke-\\w+')"
    )


PCRE_ONLY_PATTERNS = ["powershell(?!.*-nop)", "(?<=x)y", "(a)\\1"]


@pytest.mark.parametrize("pattern", PCRE_ONLY_PATTERNS)
def test_pcre_only_constructs_are_refused_with_the_reason(pattern):
    # pySigma 2 rejects these already when loading the rule (default policy uses the RE2 engine),
    # pySigma 1 leaves the check to the backend.
    with pytest.raises(SigmaError, match="does not support|is invalid"):
        convert(rule(f"    sel:\n        CommandLine|re: '{pattern}'\n    condition: sel"))


@pytest.mark.parametrize("pattern", PCRE_ONLY_PATTERNS)
def test_pcre_only_constructs_are_refused_by_the_backend_with_a_permissive_policy(pattern):
    # With a policy that accepts Python regular expressions the rule loads and the backend itself
    # has to refuse constructs that Rust regex doesn't support.
    profiles = pytest.importorskip("sigma.policy.profiles")
    yaml_text = rule(f"    sel:\n        CommandLine|re: '{pattern}'\n    condition: sel")
    with pytest.raises(SigmaError, match="does not support"):
        VarpulisBackend().convert(SigmaCollection.from_yaml(yaml_text, policy=profiles.TrustedPolicy))


def test_numbers_comparisons_null_and_existence():
    assert where(rule("    sel:\n        EventID: 4688\n    condition: sel")) == "to_float(EventID) == 4688"
    assert where(rule("    sel:\n        Size|gte: 1000\n    condition: sel")) == "to_float(Size) >= 1000"
    assert where(rule("    sel:\n        CommandLine: null\n    condition: sel")) == "is_null(CommandLine)"
    assert where(rule("    sel:\n        CommandLine|exists: true\n    condition: sel")) == (
        "not is_null(CommandLine)"
    )
    assert where(rule("    sel:\n        User|fieldref: TargetUser\n    condition: sel")) == "User == TargetUser"
    assert where(rule("    sel:\n        CommandLine|fieldref|contains: TargetUser\n    condition: sel")) == (
        "contains(CommandLine, TargetUser)"
    )


def test_a_number_is_found_as_a_number_and_as_a_text():
    # `EventID` is 4688 for one shipper and "4688" for another, and rules write both too.
    for value in ("EventID: 4688", "EventID: '4688'", "EventID|cased: '4688'"):
        assert where(rule(f"    sel:\n        {value}\n    condition: sel")) == "to_float(EventID) == 4688"
    # A text that no number is written as stays a text.
    assert where(rule("    sel:\n        Code: '0x10'\n    condition: sel")) == "lower(Code) == '0x10'"
    assert where(rule("    sel:\n        Code: '007'\n    condition: sel")) == "lower(Code) == '007'"
    # The text 6.10 is not 6.1, and past 2^53 two numbers can be one float.
    for value, text in (("6.1", "6.1"), ("'6.1'", "6.1"), ("'1234567890123456789'", "1234567890123456789")):
        assert where(rule(f"    sel:\n        Id: {value}\n    condition: sel")) == f"Id in [{text}, '{text}']"


def test_a_boolean_is_found_as_a_boolean_and_as_a_text():
    # Sysmon logs `Signed` as the text "true", other logs have booleans, and rules write both.
    for value in ("true", "'true'", "'True'"):
        assert where(rule(f"    sel:\n        Signed: {value}\n    condition: sel")) == "lower(to_string(Signed)) == 'true'"


def test_a_pattern_of_digits_reads_numbers():
    assert where(rule("    sel:\n        Port|endswith: '443'\n    condition: sel")) == "ends_with(to_string(Port), '443')"
    assert where(rule("    sel:\n        Status: '4?4'\n    condition: sel")) == "regex_match(to_string(Status), '(?s)^4.4$')"


def test_a_list_of_values_is_one_test():
    assert where(rule("    sel:\n        EventID: [4624, 4625]\n    condition: sel")) == "to_float(EventID) in [4624, 4625]"
    assert where(rule("    sel:\n        User: [Admin, root]\n    condition: sel")) == "lower(User) in ['admin', 'root']"
    assert where(rule("    sel:\n        Status: [Denied, 403]\n    filter:\n        User: x\n    condition: sel and not filter")) == (
        "(lower(Status) == 'denied' or to_float(Status) == 403) and not lower(User) == 'x'"
    )


def test_a_long_list_is_an_or_of_groups():
    # Each `or` of a chain is one level deeper, and the engine reads 256.
    names = "".join(f"\n            - 'tool{i}*'" for i in range(300))
    w = where(rule(f"    sel:\n        Image:{names}\n    condition: sel"))
    assert w.count("starts_with(lower(Image), 'tool") == 300
    assert max(group.count(" or ") for group in w.split(") or (")) == 15


def test_cidr_expands_to_prefixes():
    assert where(
        rule(
            "    sel:\n        DestinationIp|cidr: 10.0.0.0/8\n    condition: sel",
            "category: network_connection\n    product: windows",
        )
    ) == "starts_with(lower(DestinationIp), '10.')"


@pytest.mark.parametrize(
    "value, either",
    [
        ("Ip|cidr: 10.8.0.0/15", "(starts_with(lower(Ip), '10.8.') or starts_with(lower(Ip), '10.9.'))"),
        ("Ip|cidr: 10.8.0.6/31", "(lower(Ip) in ['10.8.0.6', '10.8.0.7'])"),
        (
            "Args|base64offset|contains: whoami",
            "(contains(lower(Args), 'd2hvyw1p') or contains(lower(Args), 'dob2fta') or contains(lower(Args), '3ag9hbw'))",
        ),
    ],
)
def test_a_value_that_stands_for_several_is_an_or_between_parentheses(value, either):
    detection = f"    sel:\n        {value}\n    port:\n        Port|gt: 1023\n    condition: "
    port = "to_float(Port) > 1023"
    assert where(rule(detection + "sel and port")) == f"{either} and {port}"
    assert where(rule(detection + "sel or port")) == f"{either} or {port}"
    assert where(rule(detection + "port and not sel")) == f"{port} and not {either}"


def test_lists_conditions_and_filters():
    w = where(
        rule(
            "    selection:\n"
            "        Image|endswith:\n"
            "            - '\\PsExec.exe'\n"
            "            - '\\PsExec64.exe'\n"
            "    filter:\n"
            "        ParentImage|endswith: '\\msiexec.exe'\n"
            "    condition: selection and not filter"
        )
    )
    assert w == (
        "(ends_with(lower(Image), '\\psexec.exe') or ends_with(lower(Image), '\\psexec64.exe'))"
        " and not ends_with(lower(ParentImage), '\\msiexec.exe')"
    )
    assert where(rule("    sel:\n        CommandLine|contains|all:\n            - ' -w '\n            - hidden\n    condition: sel")) == (
        "contains(lower(CommandLine), ' -w ') and contains(lower(CommandLine), 'hidden')"
    )


def test_keyword_searches_need_the_field_that_holds_the_line():
    with pytest.raises(SigmaError, match="keyword_field"):
        convert(rule("    keywords:\n        - mimikatz\n    condition: keywords"))
    assert where(
        rule("    keywords:\n        - mimikatz\n        - 'sekurlsa::*'\n    condition: keywords"),
        keyword_field="message",
    ) == "contains(lower(message), 'mimikatz') or contains(lower(message), 'sekurlsa::')"
    assert where(rule("    keywords:\n        '|re': 'fail(ed|ure)'\n    condition: keywords"), keyword_field="log-line") == (
        "regex_match(`log-line`, 'fail(ed|ure)')"
    )


def test_a_field_name_that_is_not_an_identifier_goes_between_backticks():
    program = convert(rule("    sel:\n        cs-uri-query|contains: 'cmd='\n    condition: sel", "category: webserver"))
    assert "    .where(contains(lower(`cs-uri-query`), 'cmd='))\n" in program
    # The alert's own names stay identifiers.
    assert "cs_uri_query: `cs-uri-query`" in program
    assert "c_ip: `c-ip`" in program


@pytest.mark.parametrize("word", ["if", "then", "else", "not", "null", "true", "false"])
def test_a_field_whose_name_is_a_word_of_the_language_goes_between_backticks(word):
    program = convert(rule(f"    sel:\n        '{word}': x\n        a.{word}: y\n    condition: sel"))
    assert f"    .where(lower(`{word}`) == 'x' and lower(a.`{word}`) == 'y')\n" in program
    assert f"        `{word}`: `{word}`,\n" in program


def test_what_an_alert_says_of_its_rule_keeps_its_name():
    program = convert(rule("    sel:\n        level: x\n        cs-user: y\n        cs_user: z\n    condition: sel", "product: app"))
    assert "level: 'medium'," in program
    for line in ["level_2: level", "cs_user: `cs-user`", "cs_user_2: cs_user"]:
        assert f"        {line}" in program


def test_a_rule_with_several_conditions_is_one_stream():
    program = convert(rule("    one:\n        Image: x\n    two:\n        Image: y\n    condition:\n        - one\n        - two and not one"))
    assert "    .where((lower(Image) == 'x') or (lower(Image) == 'y' and not lower(Image) == 'x'))\n" in program
    assert program.count("stream ") == 1


@pytest.mark.parametrize("field, why", [("Image: '%tools%'", "%tools%"), ("Image: ['x', '%tools%']", "%tools%")])
def test_a_placeholder_without_a_value_is_refused(field, why):
    with pytest.raises(SigmaError, match=why):
        convert(rule(f"    sel:\n        {field.replace(': ', '|expand: ', 1)}\n    condition: sel"))


def test_a_part_of_a_timestamp_is_refused():
    with pytest.raises(SigmaError, match="timestamp"):
        convert(rule("    sel:\n        UtcTime|hour: 3\n    condition: sel"))


def test_dots_can_be_one_flat_key():
    w = where(
        rule("    sel:\n        id.orig_h: 10.0.0.5\n    condition: sel", "product: zeek\n    service: conn"),
        dots="flat",
    )
    assert w == "lower(`id.orig_h`) == '10.0.0.5'"


def test_dots_read_nested_objects():
    assert where(rule("    sel:\n        process.parent.name: cmd.exe\n    condition: sel")) == (
        "lower(process.parent.name) == 'cmd.exe'"
    )


@pytest.mark.parametrize(
    "logsource, event_type",
    [
        ("category: process_creation\n    product: windows", "SysmonProcessCreate"),
        ("category: network_connection\n    product: windows", "SysmonNetworkConnect"),
        ("category: registry_set\n    product: windows", "SysmonRegistryValueSet"),
        (
            "category: registry_event\n    product: windows",
            "merge(SysmonRegistryAddDel, SysmonRegistryValueSet, Sysmon14)",
        ),
        ("category: pipe_created\n    product: windows", "merge(SysmonPipeCreated, SysmonPipeConnected)"),
        ("category: ps_script\n    product: windows", "WindowsPowershell"),
        ("category: ps_classic_start\n    product: windows", "WindowsPowershellClassic"),
        ("product: windows\n    service: powershell", "WindowsPowershell"),
        ("product: windows\n    service: security", "WindowsSecurity"),
        ("category: process_creation\n    product: linux", "LinuxProcessCreation"),
        ("category: proxy", "Proxy"),
    ],
)
def test_event_type_follows_the_log_source(logsource, event_type):
    program = convert(rule("    sel:\n        Image: x\n    condition: sel", logsource))
    assert f"stream TestRule = {event_type}\n" in program


@pytest.mark.parametrize(
    "detection, event_type",
    [
        ("    sel:\n        EventID: 29\n    condition: sel", "Sysmon29"),
        ("    sel:\n        EventID: 1\n        Image: x\n    condition: sel", "SysmonProcessCreate"),
        (
            "    sel:\n        EventID:\n            - 27\n            - 3\n    flt:\n        Image: x\n    condition: sel and not flt",
            "merge(SysmonNetworkConnect, Sysmon27)",
        ),
        (
            "    one:\n        EventID: 16\n    two:\n        EventID: 4\n        State: x\n    condition: 1 of them",
            "merge(Sysmon4, Sysmon16)",
        ),
        # What the condition does not hold to an event reads the whole log.
        ("    sel:\n        Image: x\n    condition: sel", "WindowsSysmon"),
        ("    sel:\n        EventID: 1\n    condition: not sel", "WindowsSysmon"),
        ("    one:\n        EventID: 1\n    two:\n        Image: x\n    condition: one or two", "WindowsSysmon"),
        ("    sel:\n        EventID|gte: 25\n    condition: sel", "WindowsSysmon"),
        # Two of them on one event: the rule never matches, and says so itself.
        ("    one:\n        EventID: 1\n    two:\n        EventID: 3\n    condition: one and two", "WindowsSysmon"),
        # Each of its conditions counts.
        (
            "    one:\n        EventID: 1\n    two:\n        EventID: 3\n    condition:\n        - one\n        - two",
            "merge(SysmonProcessCreate, SysmonNetworkConnect)",
        ),
        (
            "    one:\n        EventID: 1\n    two:\n        Image: x\n    condition:\n        - one\n        - two",
            "WindowsSysmon",
        ),
    ],
)
def test_a_rule_on_the_sysmon_log_reads_the_events_it_names(detection, event_type):
    program = convert(rule(detection, "product: windows\n    service: sysmon"))
    assert f"stream TestRule = {event_type}\n" in program


def test_rules_on_the_same_events_of_the_sysmon_log_read_them_as_one_stream():
    one, two = (
        rule(f"    sel:\n        EventID:\n            - 4\n            - 16\n        State: {x}\n    condition: sel", logs)
        for x in "xy"
        for logs in ["product: windows\n    service: sysmon"]
    )
    program = convert(one + "---" + two.replace("Test rule", "Other rule").replace("0001", "0002"))
    assert "stream WindowsSysmonEvents = merge(Sysmon4, Sysmon16)\n" in program
    assert "stream TestRule = WindowsSysmonEvents\n" in program
    assert "stream OtherRule = WindowsSysmonEvents\n" in program


def test_the_names_of_the_sysmon_events_are_those_of_the_categories():
    named = {t for types in SYSMON_EVENT_TYPES.values() for t in ([types] if isinstance(types, str) else types)}
    assert set(SYSMON_EVENT_NAMES.values()) == {t for t in named if not re.fullmatch(r"Sysmon\d+", t)}


def test_a_powershell_category_is_its_channel_and_event_id():
    assert where(
        rule("    sel:\n        ScriptBlockText|contains: x\n    condition: sel", "category: ps_script\n    product: windows")
    ) == "to_float(EventID) == 4104 and (contains(lower(ScriptBlockText), 'x'))"
    assert where(
        rule("    sel:\n        Data|contains: x\n    condition: sel", "category: ps_classic_start\n    product: windows")
    ) == "to_float(EventID) == 400 and (contains(lower(Data), 'x'))"


def test_rules_over_the_same_sysmon_events_read_them_as_one_stream():
    logs = "category: registry_event\n    product: windows"
    one, two = (rule(f"    sel:\n        Image: {x}\n    condition: sel", logs) for x in "xy")
    program = convert(one + "---" + two.replace("Test rule", "Other rule").replace("0001", "0002"))
    assert "stream WindowsRegistryEvent = merge(SysmonRegistryAddDel, SysmonRegistryValueSet, Sysmon14)\n" in program
    assert "stream TestRule = WindowsRegistryEvent\n" in program
    assert "stream OtherRule = WindowsRegistryEvent\n" in program


def test_a_rule_over_several_sysmon_events_carries_the_context_of_each():
    program = convert(rule("    sel:\n        TargetObject|contains: x\n    condition: sel", "category: registry_event\n    product: windows"))
    assert "Details: Details" in program
    assert "TargetObject: TargetObject" in program


@pytest.mark.parametrize(
    "logsource",
    [
        "product: windows\n    service: security",
        "category: ps_script\n    product: windows",
        "category: raw_access_thread\n    product: windows",
        "product: windows\n    service: system",
    ],
)
def test_every_windows_alert_says_which_machine(logsource):
    program = convert(rule("    sel:\n        Data: x\n    condition: sel", logsource))
    assert "Computer: Computer" in program
    assert "Hostname: Hostname" in program


def test_event_type_can_be_forced():
    program = convert(rule("    sel:\n        Image: x\n    condition: sel"), event_type="ProcessEvents")
    assert "stream TestRule = ProcessEvents\n" in program


def test_the_alert_names_the_rule_and_carries_what_an_analyst_needs():
    program = convert(rule("    sel:\n        Image|endswith: '\\PsExec.exe'\n    condition: sel"))
    assert "rule: 'Test rule'" in program
    assert "sigma_id: '1b0b2c3d-0000-4000-8000-000000000001'" in program
    assert "level: 'medium'" in program
    for f in ["Image: Image", "Computer: Computer", "CommandLine: CommandLine", "ParentImage: ParentImage"]:
        assert f in program


def test_the_vejas_format_binds_sources_and_alerts_to_the_bus():
    program = VarpulisBackend(subject_prefix="sysmon", alert_subject="alerts.soc").convert(
        SigmaCollection.from_yaml(rule("    sel:\n        Image: x\n    condition: sel")), "vejas"
    )
    assert "connector Bus = nats" in program
    assert "stream SysmonProcessCreateSource = SysmonProcessCreate\n    .from(Bus, topic: 'sysmon.SysmonProcessCreate')" in program
    assert "stream TestRule = SysmonProcessCreateSource\n" in program
    assert "    .to(Bus, topic: 'alerts.soc')" in program


def test_the_vejas_format_merges_the_sources_of_a_rule_over_several_events():
    program = VarpulisBackend().convert(
        SigmaCollection.from_yaml(
            rule("    sel:\n        TargetObject: x\n    condition: sel", "category: registry_event\n    product: windows")
        ),
        "vejas",
    )
    for t in ["SysmonRegistryAddDel", "SysmonRegistryValueSet", "Sysmon14"]:
        assert f"stream {t}Source = {t}\n    .from(Bus, topic: 'logs.{t}')" in program
    assert "stream TestRule = merge(SysmonRegistryAddDelSource, SysmonRegistryValueSetSource, Sysmon14Source)\n" in program
