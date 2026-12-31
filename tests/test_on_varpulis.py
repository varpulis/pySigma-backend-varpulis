"""The converted programs, run by the engine they are written for.

A backend that emits text which looks right is only half tested: these tests
hand every program to `varpulis check`, then replay events through
`varpulis simulate` and count the alerts. Set VARPULIS_BIN, or put `varpulis`
on the PATH; without it they are skipped, and say so.
"""

import json
import os
import pathlib
import shutil
import subprocess

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.varpulis import VarpulisBackend

HERE = pathlib.Path(__file__).parent
VARPULIS = os.environ.get("VARPULIS_BIN") or shutil.which("varpulis")

pytestmark = pytest.mark.skipif(not VARPULIS, reason="no varpulis binary (set VARPULIS_BIN)")


def program_for(rules: str, output_format: str = "default") -> str:
    collection = SigmaCollection.load_ruleset([str(HERE / "rules" / rules)])
    return VarpulisBackend().convert(collection, output_format)


def check(program: str, tmp_path: pathlib.Path) -> pathlib.Path:
    path = tmp_path / "program.vpl"
    path.write_text(program)
    result = subprocess.run([VARPULIS, "check", str(path)], capture_output=True, text=True)
    said = result.stdout + result.stderr
    assert result.returncode == 0 and "warning" not in said, f"{said}\n{program}"
    return path


def alerts(program: pathlib.Path, events: str) -> list[dict]:
    result = subprocess.run(
        # A name is a file of `events/`; an absolute path is itself.
        [VARPULIS, "simulate", "-p", str(program), "-e", str(HERE / "events" / events)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]


def test_the_file_name_rule_sees_psexec_and_misses_it_renamed(tmp_path):
    program = check(program_for("psexec.yml"), tmp_path)
    assert [a["rule"] for a in alerts(program, "psexec_named.jsonl")] == ["Psexec Execution"]
    assert alerts(program, "lateral_movement.jsonl") == []


def test_the_behaviour_correlation_catches_the_renamed_binary(tmp_path):
    program = check(program_for("lateral_movement.yml"), tmp_path)
    found = alerts(program, "lateral_movement.jsonl")
    assert [a["rule"] for a in found] == ["Lateral movement over SMB, judged on behaviour"]
    alert = found[0]
    assert alert["SmbConnection_Hostname"] == "WS01"
    assert alert["ServiceChild_Hostname"] == "DC01"
    assert alert["ServiceChild_ParentImage"].lower().endswith("\\services.exe")
    assert alert["level"] == "critical"
    assert alert["mitre"] == "T1021.002"


def test_counts_fire_once_per_address_that_crosses_the_threshold(tmp_path):
    program = check(program_for("brute_force.yml"), tmp_path)
    found = alerts(program, "brute_force.jsonl")
    by_rule = {a["rule"]: a for a in found}
    assert sorted(by_rule) == [
        "Many failed logons from one address",
        "Password spraying, one address and many accounts",
    ]
    assert by_rule["Many failed logons from one address"]["IpAddress"] == "10.0.0.66"
    assert by_rule["Many failed logons from one address"]["count"] == 6
    assert by_rule["Password spraying, one address and many accounts"]["count"] == 5


def test_a_category_over_several_sysmon_events_sees_each_and_powershell_is_read_by_channel(tmp_path):
    program = check(program_for("windows_channels.yml"), tmp_path)
    found = alerts(program, "windows_channels.jsonl")
    assert found and all(a["Computer"] == "WS01" for a in found)
    run_keys = [a for a in found if a["rule"] == "Run key written"]
    assert sorted(a["TargetObject"][-1] for a in run_keys) == ["a", "b", "c"]
    # ps_script is event 4104 of the PowerShell channel; the service rule sees
    # the whole channel, the module log included.
    assert [a["rule"] for a in found if "Mimikatz" in a["rule"]] == [
        "Mimikatz in a PowerShell script block",
        "PowerShell channel mentions Mimikatz",
        "PowerShell channel mentions Mimikatz",
    ]


def test_temporal_over_four_rules_fires_once_all_four_are_seen(tmp_path):
    program = check(program_for("temporal_four.yml"), tmp_path)
    found = [a for a in alerts(program, "temporal_four.jsonl") if a["rule"].startswith("Console session")]
    assert [a["timestamp"] for a in found] == ["2026-01-01T10:01:30Z"]


def test_a_temporal_over_a_count_fires_for_the_session_that_had_the_burst(tmp_path):
    # Only the first session had three uploads. The alert comes with the last of what it needs, the logout.
    program = check(program_for("chained_temporal.yml"), tmp_path)
    found = [a for a in alerts(program, "chained_temporal.jsonl") if a["rule"].startswith("Login, upload burst")]
    assert [a["timestamp"] for a in found] == ["2026-01-01T10:00:40Z"]
    assert found[0]["WebLogout_cs_uri_stem"] == "/logout"


@pytest.mark.parametrize(
    "rules",
    [
        "psexec.yml",
        "lateral_movement.yml",
        "brute_force.yml",
        "windows_channels.yml",
        "temporal_four.yml",
        "chained_temporal.yml",
    ],
)
def test_the_vejas_program_checks(rules, tmp_path):
    check(program_for(rules, "vejas"), tmp_path)


# --- rules and events written here -------------------------------------------


def rule(name: str, act: str | list[str], **more) -> dict:
    return {
        "title": name,
        "name": name,
        "status": "test",
        "logsource": {"product": "app", "service": "audit"},
        "detection": {"selection": {"act": act}, "condition": "selection"},
        "level": "low",
        **more,
    }


def correlation(name: str, kind: str, rules: list[str], by: list[str] | None = None, timespan: str = "10m", **more) -> dict:
    body = {"type": kind, "rules": rules, "timespan": timespan, **({"group-by": by} if by else {}), **more}
    return {"title": name, "name": name, "status": "test", "correlation": body, "level": "high"}


def event(second: float, act: str, **fields) -> dict:
    """An event so long after ten o'clock. `user__name` is `user.name`, `cs_host_` is `cs-host`."""
    hours, rest = divmod(int(second), 3600)
    out = {"type": "AppAudit", "@timestamp": f"2026-01-01T{10 + hours:02}:{rest // 60:02}:{rest % 60:02}Z", "act": act}
    for name, value in fields.items():
        *path, last = name.split("__")
        inner = out
        for part in path:
            inner = inner.setdefault(part, {})
        inner[last[:-1].replace("_", "-") if last.endswith("_") else last] = value
    return out


def run(documents: list[dict], events: list[dict], tmp_path: pathlib.Path, **options) -> list[dict]:
    """The alerts, in their order. The log goes on after the events, so every window ends."""
    program = check(VarpulisBackend(**options).convert(SigmaCollection.from_dicts(documents)), tmp_path)
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in [*events, event(12 * 3600, "nothing")]))
    return alerts(program, str(path))


def told(found: list[dict], *names: str) -> list[tuple]:
    """When, and these fields; what comes at one instant comes in no order."""
    return sorted(((a["timestamp"].removeprefix("2026-01-01T"), *(a.get(n) for n in names)) for a in found), key=str)


FAIL, OK, NEW = rule("Fail", "fail"), rule("Success", "ok"), rule("NewProcess", "new")

SHAPES = {
    "event_count": ({"condition": {"gte": 2}}, "10:09:59.999999999Z"),
    "value_count": ({"condition": {"field": "act", "gte": 2}}, "10:09:59.999999999Z"),
    "temporal": ({}, "10:00:05Z"),
    "temporal on a number": ({"condition": {"gt": 1}, "rules": ["Fail", "Success", "NewProcess"]}, "10:09:59.999999999Z"),
    "temporal_ordered": ({}, "10:00:05Z"),
}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize(
    "by, first, second",
    [
        (["User", "Host"], {"User": "a|b", "Host": "c"}, {"User": "a", "Host": "b|c"}),
        (["user.name"], {"user__name": "ana"}, {"user__name": "bob"}),
        (["cs-host", "user.name", "Site"], {"cs_host_": "h", "user__name": "ana", "Site": 7}, {"cs_host_": "h", "user__name": "ana", "Site": 8}),
    ],
    ids=["two fields", "a path", "three fields"],
)
def test_events_make_a_group_when_all_its_fields_are_equal(shape, by, first, second, tmp_path):
    more, date = SHAPES[shape]
    rules = [FAIL, OK, NEW, correlation("Together", shape.split()[0], more.get("rules", ["Fail", "Success"]), by, **{k: v for k, v in more.items() if k != "rules"})]
    found = run(
        rules,
        [
            event(0, "fail", **first),
            event(1, "ok", **second),
            event(2, "ok", **{k: v for k, v in first.items() if k != list(first)[-1]}),
            event(3, "ok", **{**first, list(first)[-1]: None}),
            event(5, "ok", **first),
        ],
        tmp_path,
    )
    names = [n.replace("-", "_").replace(".", "_") for n in by]
    assert told(found, *names) == [(date, *first.values())]


@pytest.mark.parametrize("other", [True, False])
def test_a_rule_that_raises_alerts_is_read_whole_by_the_correlations(other, tmp_path):
    # `Host` is not among the fields that the alert of `Fail` shows.
    found = run(
        [
            FAIL,
            OK,
            correlation("Sequence", "temporal_ordered", ["Fail", "Success"], ["Host", "cs-user"], generate=True),
            correlation("Count", "event_count", ["Fail"], ["Host"], condition={"gte": 2}, generate=other),
        ],
        [event(0, "fail", Host="h", cs_user_="u"), event(1, "fail", Host="h", cs_user_="u"), event(2, "ok", Host="h", cs_user_="u")],
        tmp_path,
    )
    assert sorted((a["rule"], a.get("Host"), a.get("cs_user"), a.get("count")) for a in found) == [
        ("Count", "h", None, 2),
        ("Fail", None, None, None),
        ("Fail", None, None, None),
        ("Sequence", "h", "u", None),
        ("Success", None, None, None),
    ]


def test_a_count_over_several_rules_counts_the_events_of_each_and_an_event_of_two_once(tmp_path):
    ssh, rdp = rule("SshFailure", ["ssh", "both"]), rule("RdpFailure", ["rdp", "both"])
    found = run(
        [
            ssh,
            rdp,
            correlation(
                "Failures", "event_count", ["SshFailure", "RdpFailure"], ["account"],
                condition={"gte": 1, "field": "account"},  # A `field` says nothing in a count of events.
                aliases={"account": {"SshFailure": "user", "RdpFailure": "TargetUserName"}},
            ),
        ],
        [
            event(0, "ssh", user="ana"),
            event(1, "rdp", TargetUserName="ana"),
            event(2, "rdp", TargetUserName="bob"),
            event(3, "both", user="ana", TargetUserName="ana"),
        ],
        tmp_path,
    )
    assert sorted((a["account"], a["count"]) for a in found) == [("ana", 3), ("bob", 1)]


NUMBERS, TRUE = [4624, "4624", 4624.0], [True, "true", "TRUE"]


@pytest.mark.parametrize(
    "value, found",
    [
        ({"v": 4624}, NUMBERS),
        ({"v": "4624"}, NUMBERS),
        ({"v": [4624, "no"]}, NUMBERS),
        ({"v|gte": 4624}, [*NUMBERS, 5000, "5000"]),
        ({"v|startswith": "46"}, NUMBERS),
        ({"v": "4?24"}, NUMBERS),
        ({"v": 6.1}, [6.1, "6.1"]),
        ({"v": "6.1"}, [6.1, "6.1"]),
        ({"v": True}, TRUE),
        ({"v": "True"}, TRUE),
        ({"v": False}, [False, "false"]),
        ({"v": "?*"}, ["4624", "5000", "x4624", "6.1", "6.10", "true", "TRUE", "false"]),
    ],
)
def test_a_value_is_found_whatever_the_shipper_writes(value, found, tmp_path):
    seen = rule("Seen", "x", detection={"selection": value, "condition": "selection"}, fields=["id"])
    values = [*NUMBERS, 5000, "5000", "x4624", 6.1, "6.1", "6.10", *TRUE, False, "false", None]
    events = [event(i, "x", id=i, v=v) for i, v in enumerate(values)] + [event(30, "x", id=30)]
    assert [values[a["id"]] for a in run([seen], events, tmp_path)] == found


@pytest.mark.parametrize("value", [{"ip|cidr": "172.16.0.0/12"}, {"args|windash|contains": " -enc"}, {"args|base64offset|contains": "whoami"}])
@pytest.mark.parametrize("condition, ids", [("one and port", [1]), ("port and not one", [3]), ("not one", [3, 4]), ("one or port", [1, 2, 3])])
def test_a_value_that_stands_for_several_is_one_test(value, condition, ids, tmp_path):
    seen = rule("Seen", "x", detection={"act": {"act": "x"}, "one": value, "port": {"port": 443}, "condition": f"act and ({condition})"})
    seen["fields"] = ["id"]
    one, other = {"ip": "172.20.1.1", "args": "x /enc eHdob2FtaXg="}, {"ip": "172.32.1.1", "args": "x"}
    events = [event(i, "x", id=i, port=443 if i % 2 else 80, **(one if i < 3 else other)) for i in (1, 2, 3, 4)]
    assert [a["id"] for a in run([seen], events, tmp_path)] == ids


@pytest.mark.parametrize("word", ["if", "then", "else", "not", "null", "true", "false", "in", "as", "key", "value", "end", "stream", "count"])
def test_a_field_can_have_any_name(word, tmp_path):
    seen = rule("Seen", "x", detection={"selection": {word: "yes"}, "condition": "selection"})
    found = run(
        [seen, correlation("Twice", "event_count", ["Seen"], [word, f"a.{word}"], condition={"gte": 2}, generate=True)],
        [event(i, "x", **{word: "yes", f"a__{word}": i // 2}) for i in range(3)],
        tmp_path,
    )
    assert [a["rule"] for a in found] == ["Seen", "Seen", "Seen", "Twice"]
    assert found[0][word] == "yes" and found[3][f"a_{word}"] == 0


def test_what_an_alert_says_of_its_rule_keeps_its_name(tmp_path):
    found = run(
        [FAIL, correlation("Meet", "event_count", ["Fail"], ["rule", "level", "count", "cs-user", "cs_user"], condition={"gte": 2})],
        [event(i, "fail", rule="r", level="l", count="c", cs_user_="dash", cs_user="line") for i in range(2)],
        tmp_path,
    )
    assert [{k: v for k, v in a.items() if k not in ("timestamp", "event_type")} for a in found] == [
        {
            "rule": "Meet", "level": "high", "count": 2,
            "rule_2": "r", "level_2": "l", "count_2": "c", "cs_user": "dash", "cs_user_2": "line",
        }
    ]


@pytest.mark.parametrize(
    "kind, more, measured",
    [
        ("value_count", {}, 5),
        ("value_sum", {}, 60),
        ("value_avg", {}, 15),
        ("value_median", {}, 15),
        ("value_percentile", {"percentile": 50}, 15),
    ],
)
def test_an_event_without_a_value_is_not_measured(kind, more, measured, tmp_path):
    found = run(
        [FAIL, correlation("Measured", kind, ["Fail"], condition={"field": "size", "gte": 1, **more})],
        [event(i, "fail", **size) for i, size in enumerate(
            [{}, {"size": 10}, {"size": "10"}, {"size": None}, {"size": 20}, {"size": 20}, {"size": "many"}]
        )],
        tmp_path,
    )
    # 10, "10", 20 and "many" are four values for a count of values; the rest is about numbers.
    assert [a["count"] for a in found] == [4 if kind == "value_count" else measured]


TEN, BRUTE_FORCE = (
    correlation("Failures", "event_count", ["Fail"], ["User"], condition={"gte": 10}),
    correlation("BruteForce", "temporal_ordered", ["Failures", "Success"], ["User"]),
)


@pytest.mark.parametrize(
    "failures, successes, when",
    [
        (range(10), [39], ["10:00:39Z"]),
        (range(10), [605], ["10:10:05Z"]),
        (range(10), [669], []),
        (range(20), [60, 61, 62], ["10:01:00Z"]),
        (range(9), [12], []),
        ([0, 1, 2, 3, 4, 10, 11, 12, 13, 14], [6], []),
        (range(0, 900, 90), [901], []),
        ([0, *range(590, 595), *range(601, 607)], [620], ["10:10:20Z"]),
    ],
    ids=["ten", "ten, ten minutes ago", "ten, too long ago", "twenty", "nine", "five on each side", "ten, too slow", "over two windows"],
)
def test_ten_failures_then_a_success_are_told_at_the_success(failures, successes, when, tmp_path):
    events = [event(t, "fail", User="ana") for t in failures] + [event(t, "ok", User="ana") for t in successes]
    found = run([FAIL, OK, TEN, BRUTE_FORCE], sorted(events, key=lambda e: e["@timestamp"]), tmp_path)
    assert told(found, "rule", "User") == [(t, "BruteForce", "ana") for t in when]


def test_a_count_of_values_then_an_event_is_told_at_the_event(tmp_path):
    found = run(
        [
            FAIL,
            OK,
            correlation("Spraying", "value_count", ["Fail"], ["ip"], condition={"field": "User", "gte": 3}),
            correlation("Sprayed", "temporal_ordered", ["Spraying", "Success"], ["ip"]),
        ],
        [event(i, "fail", ip="10.0.0.1", User=u) for i, u in enumerate(["ana", "ana", "bob", "ana", "bob", "eve", "dan"])]
        + [event(8, "ok", ip="10.0.0.2"), event(9, "ok", ip="10.0.0.1"), event(10, "ok", ip="10.0.0.1")],
        tmp_path,
    )
    assert told(found, "rule", "ip") == [("10:00:09Z", "Sprayed", "10.0.0.1")]


def test_a_sum_and_an_event_near_it_are_told_when_the_window_of_the_sum_ends(tmp_path):
    found = run(
        [
            FAIL,
            NEW,
            correlation("Volume", "value_sum", ["Fail"], ["Host"], condition={"field": "size", "gt": 100}),
            correlation("Exfiltration", "temporal_ordered", ["NewProcess", "Volume"], ["Host"], timespan="5m"),
        ],
        [event(0, "new", Host="h", act_id=1), event(400, "new", Host="h"), event(500, "fail", Host="h", size=90), event(520, "fail", Host="h", size="90")],
        tmp_path,
    )
    # The first new process is more than five minutes before; the window opens at 500 s.
    assert told(found, "rule", "Host") == [("10:18:19.999999999Z", "Exfiltration", "h")]


@pytest.mark.parametrize(
    "successes, when, which",
    [
        ([61], "10:05:59.999999999Z", 61),
        ([1, 61], "10:05:59.999999999Z", 61),
        ([*range(1, 41), 61], "10:05:59.999999999Z", 61),
        ([1, 400], "10:06:40Z", 400),
        ([1], None, None),
        ([1, 700], None, None),
    ],
)
def test_a_sum_between_two_rules_is_followed_by_the_event_that_comes_after_it(successes, when, which, tmp_path):
    found = run(
        [
            FAIL,
            NEW,
            rule("Success", "ok", fields=["id"]),
            correlation("Volume", "value_sum", ["Fail"], timespan="5m", condition={"field": "size", "gt": 100}),
            correlation("Exfiltration", "temporal_ordered", ["NewProcess", "Volume", "Success"]),
        ],
        # The window of the sum opens at 60 s and ends at 360 s. The new process is at 0 s, and the ten minutes start there.
        sorted([event(0, "new"), event(60, "fail", size=200), *(event(s, "ok", id=s) for s in successes)], key=lambda e: e["@timestamp"]),
        tmp_path,
    )
    assert told(found, "rule", "Success_id") == ([(when, "Exfiltration", which)] if when else [])


def test_a_correlation_reads_a_temporal_and_each_raises_its_alerts(tmp_path):
    found = run(
        [
            FAIL,
            OK,
            NEW,
            correlation("Both", "temporal", ["Fail", "Success"], ["User"], timespan="1m", generate=True),
            correlation("Then", "temporal_ordered", ["Both", "NewProcess"], ["User"], generate=True),
        ],
        [event(0, "ok", User="ana"), event(1, "fail", User="ana"), event(2, "new", User="bob"), event(3, "new", User="ana")],
        tmp_path,
    )
    assert told(found, "rule") == [
        ("10:00:00Z", "Success"),
        ("10:00:01Z", "Both"),
        ("10:00:01Z", "Fail"),
        ("10:00:02Z", "NewProcess"),
        ("10:00:03Z", "NewProcess"),
        ("10:00:03Z", "Then"),
    ]


@pytest.mark.parametrize(
    "kind, log, groups",
    [
        ("temporal_ordered", "AAB", ["A2 B1"]),
        ("temporal_ordered", "ABB", ["A1 B1"]),
        ("temporal_ordered", "ABAB", ["A1 B1", "A2 B2"]),
        ("temporal_ordered", "BA", []),
        ("temporal_ordered", "AABC", ["A2 B1 C1"]),
        ("temporal_ordered", "ABAC", ["A1 B1 C1"]),
        ("temporal_ordered", "ABABC", ["A2 B2 C1"]),
        ("temporal", "AAB", ["A2 B1"]),
        ("temporal", "ABB", ["A1 B1"]),
        ("temporal", "ABA", ["A1 B1", "A2 B1"]),
        ("temporal", "BAA", ["A1 B1"]),
        ("temporal", "ABABC", ["A2 B2 C1"]),
        ("temporal", "CBABC", ["A1 B1 C1", "A1 B2 C2"]),
    ],
)
def test_which_events_a_correlation_takes_from_a_burst(kind, log, groups, tmp_path):
    names = sorted(set(log))
    rules = [{**rule(name, name.lower()), "fields": ["id"]} for name in names]
    events = [event(i, a.lower(), User="ana", id=f"{a}{log[: i + 1].count(a)}") for i, a in enumerate(log)]
    found = run([*rules, correlation("Near", kind, names, ["User"])], events, tmp_path)
    assert [" ".join(a[f"{name}_id"] for name in names) for a in found] == groups


@pytest.mark.parametrize("options, minutes, found", [({}, 50, 1), ({}, 80, 0), ({"out_of_order": "4h"}, 80, 1), ({"out_of_order": "0"}, 50, 0)])
@pytest.mark.parametrize("kind", ["temporal_ordered", "temporal"])
def test_an_event_behind_others_of_its_log_counts_for_as_long_as_asked(kind, options, minutes, found, tmp_path):
    """A machine that was away sends what happened there, after what the others sent."""
    rules = [rule("First", "first"), rule("Second", "second"), correlation("Near", kind, ["First", "Second"], ["User"])]
    log = [event(0, "first", User="ana"), event(60 * minutes, "first", User="bob"), event(5, "second", User="ana")]
    assert len(run(rules, log, tmp_path, **options)) == found


def test_an_event_that_matches_two_rules_of_a_temporal_of_three_adds_no_alert(tmp_path):
    rules = [rule("Wide", ["x", "y"]), rule("Narrow", "x"), rule("Third", "z"), correlation("Near", "temporal", ["Wide", "Narrow", "Third"])]
    found = run(rules, [event(0, "x"), event(1, "x"), event(2, "z")], tmp_path)
    assert told(found, "rule") == [("10:00:02Z", "Near")]


@pytest.mark.parametrize("category, kind", [("registry_event", "SysmonRegistryValueSet"), ("process_creation", "SysmonProcessCreate")])
def test_one_event_stands_for_two_rules_of_a_temporal_and_takes_one_step_of_a_sequence(category, kind, tmp_path):
    logs = {"product": "windows", "category": category}
    rules = [
        rule("Wide", ["x", "y"], logsource=logs),
        rule("Narrow", "x", logsource=logs),
        correlation("AnyOrder", "temporal", ["Wide", "Narrow"]),
        correlation("InOrder", "temporal_ordered", ["Wide", "Narrow"]),
    ]
    one = [{**event(0, "x"), "type": kind}]
    assert told(run(rules, one, tmp_path), "rule") == [("10:00:00Z", "AnyOrder")]
    two = [{**event(0, "y"), "type": kind}, {**event(1, "x"), "type": kind}]
    assert told(run(rules, two, tmp_path), "rule") == [("10:00:01Z", "AnyOrder"), ("10:00:01Z", "InOrder")]


@pytest.mark.parametrize("timespan", ["90s", "2m", "3h", "2d", "1w", "1M", "1y"])
def test_every_unit_of_time_is_read(timespan, tmp_path):
    both, by = ["Fail", "Success"], ["User", "Host"]
    rules = [
        FAIL,
        OK,
        correlation("AnyOrder", "temporal", both, by, timespan),
        correlation("InOrder", "temporal_ordered", both, by, timespan),
        correlation("Count", "event_count", both, by, timespan, condition={"gte": 2}),
    ]
    found = run(rules, [event(0, "fail", User="ana", Host="h"), event(80, "ok", User="ana", Host="h")], tmp_path)
    assert sorted(a["rule"] for a in found) == ["AnyOrder", "Count", "InOrder"]


def test_the_options_hold_for_correlations_too(tmp_path):
    ssh = rule("Ssh", "x", detection={"selection": {"id.resp_p": 22}, "condition": "selection"})
    line = rule("Line", "x", detection={"words": ["mimikatz"], "condition": "words"}, logsource={"product": "other"})
    found = run(
        [
            ssh,
            line,
            correlation("Together", "temporal", ["Ssh", "Line"], ["id.orig_h"], timespan="1m"),
            correlation("Count", "event_count", ["Ssh", "Line"], ["id.orig_h"], timespan="1m", condition={"gte": 2}),
        ],
        [
            {**event(0, "x"), "id.orig_h": "10.0.0.5", "id.resp_p": 22},
            {**event(1, "x"), "id.orig_h": "10.0.0.5", "message": "Mimikatz"},
        ],
        tmp_path,
        dots="flat",
        event_type="AppAudit",
        keyword_field="message",
    )
    assert told(found, "rule", "id_orig_h") == [
        ("10:00:01Z", "Together", "10.0.0.5"),
        ("10:00:59.999999999Z", "Count", "10.0.0.5"),
    ]
