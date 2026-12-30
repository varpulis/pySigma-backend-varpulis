"""Random collections over random logs: the alerts of the converted program are those of a reference in plain Python,
written from the Sigma specification and from what the README says of windows and groups.

No two events have the same time, none matches two rules, and none is read twice by a correlation over a correlation:
there is one right answer.
"""

import collections
import datetime
import json
import random

import pytest
from sigma.collection import SigmaCollection
from test_on_varpulis import alerts, check, pytestmark  # noqa: F401  (skipped without a varpulis binary)

from sigma.backends.varpulis import VarpulisBackend

NS = 1_000_000  # The events' times are in milliseconds, those of the alerts in nanoseconds.
START = 1_767_261_600_000  # 2026-01-01, ten o'clock
MEASURES = {
    "event_count": len,
    "value_count": lambda values: len(set(values)),
    "value_sum": sum,
    "value_avg": lambda values: sum(values) / len(values),
    "value_median": lambda values: percentile(values, 50),
    "value_percentile": lambda values: percentile(values, 90),
    "temporal": lambda values: len(set(values)),
}
HOLDS = {"gte": lambda a, b: a >= b, "gt": lambda a, b: a > b, "lte": lambda a, b: a <= b, "lt": lambda a, b: a < b, "eq": lambda a, b: a == b}


def percentile(values: list[float], percent: int) -> float:
    values, place = sorted(values), (len(values) - 1) * percent / 100
    low, high = values[int(place)], values[min(int(place) + 1, len(values) - 1)]
    return low + (high - low) * (place % 1)


def span(correlation: dict) -> int:
    return int(correlation["timespan"].removesuffix("s")) * 1000 * NS


def read(event: dict, path: str):
    if path in event:  # A correlation has its fields by their names, an event has nested ones.
        return event[path]
    for part in path.split("."):
        event = event.get(part) if isinstance(event, dict) else None
    return event


class Reference:
    def __init__(self, documents: list[dict], events: list[dict]):
        self.documents, self.events = {d["name"]: d for d in documents}, events

    def alerts(self) -> list[tuple]:
        read_by = collections.defaultdict(list)
        for d in self.documents.values():
            for name in d.get("correlation", {}).get("rules", []):
                read_by[name].append(d["correlation"].get("generate", False))
        silent = {name for name, generate in read_by.items() if not any(generate)}
        return [(name, time, shown) for name in self.documents if name not in silent for time, _, shown in self.gives(name)]

    def gives(self, name: str, to_temporal: bool = False) -> list[tuple]:
        """What a document gives, in time order: when, the fields correlations can read, and what its alert shows."""
        document = self.documents[name]
        if "detection" in document:
            act = document["detection"]["selection"]["act"]
            return [(e["timestamp"] * NS, e, {"id": e["id"]}) for e in self.events if e["act"] == act]
        c = document["correlation"]
        by, whole = c.get("group-by", []), c["type"].startswith("temporal") and "condition" not in c
        groups = collections.defaultdict(list)
        for rule in c["rules"]:
            names = [c.get("aliases", {}).get(field, {}).get(rule, field) for field in by]
            for time, fields, shown in self.gives(rule, to_temporal=whole):
                key, value = tuple(read(fields, n) for n in names), self.value(c, rule, fields)
                if None not in key and value is not None:
                    groups[key].append((time, rule, value, shown.get("id")))
        found = self.nearest if whole else self.reached if to_temporal else self.windows
        out = [
            (time, dict(zip(by, key)), {**dict(zip(by, key)), **shown})
            for key, rows in groups.items()
            for time, shown in found(c, sorted(rows, key=lambda row: row[0]))
        ]
        return sorted(out, key=lambda hit: hit[0])

    @staticmethod
    def value(c: dict, rule: str, fields: dict):
        if not c["type"].startswith("value"):
            return rule
        value = read(fields, c["condition"]["field"])
        if c["type"] == "value_count" or value is None:
            return value
        return float(value) if str(value).replace(".", "").isdigit() else None

    @staticmethod
    def holds(c: dict, measured: float) -> bool:
        return all(HOLDS[op](measured, c["condition"][op]) for op in HOLDS if op in c["condition"])

    def windows(self, c: dict, rows: list[tuple]):
        """One value per window: it opens on the first event of the group and holds the timespan."""
        while rows:
            end = rows[0][0] + span(c)
            inside, rows = [r for r in rows if r[0] < end], [r for r in rows if r[0] >= end]
            measured = MEASURES[c["type"]]([value for _, _, value, _ in inside])
            if self.holds(c, measured):
                yield end - 1, {"rules" if c["type"] == "temporal" else "count": measured}

    @staticmethod
    def reached(c: dict, rows: list[tuple]):
        """A count of at least N, at the event that reaches it: from each event on, N of them within the timespan. An
        event that reaches several counts tells one."""
        n = c["condition"].get("gte") or c["condition"]["gt"] + 1
        ends = set()
        for i, (start, _, first, _) in enumerate(rows):
            seen = [first]
            for time, _, value, _ in rows[i + 1 :]:
                if time - start > span(c):
                    break
                if c["type"] == "event_count" or value not in seen:
                    seen.append(value)
                    if len(seen) == n:
                        ends.add(time)
                        break
        return [(time, {}) for time in sorted(ends)]

    @staticmethod
    def nearest(c: dict, rows: list[tuple]):
        """For each event that ends a group (an event of each rule within the timespan, in their order for a
        `temporal_ordered`), the closest group that ends there: the one that began last."""
        rules, ordered = c["rules"], c["type"] == "temporal_ordered"
        closest = {}  # By the time of the last event; a group that begins later replaces one that began earlier.
        for i, (start, first, _, id) in enumerate(rows):
            if ordered and first != rules[0]:
                continue
            ids = {first: id}
            for time, rule, _, id in rows[i + 1 :]:
                if time - start > span(c):
                    break
                if rule == rules[len(ids)] if ordered else rule not in ids:
                    ids[rule] = id
                if len(ids) == len(rules):
                    closest[time] = {f"{rule}_id": id for rule, id in ids.items() if id is not None}
                    break
        return sorted(closest.items())


def collection(rnd: random.Random) -> list[dict]:
    """Four rules, a correlation over some of them, and often one over it."""
    logs = [{"product": "app", "service": "one"}, {"product": "windows", "category": "registry_event"}]
    documents = [
        {
            "title": f"Rule{act.upper()}",
            "name": f"Rule{act.upper()}",
            "status": "test",
            "logsource": rnd.choice(logs),
            "detection": {"selection": {"act": act}, "condition": "selection"},
            "fields": ["id"],
        }
        for act in "abcd"
    ]

    def correlate(name: str, kind: str, rules: list[str], by: list[str], **more) -> None:
        body = {"type": kind, "rules": rules, "timespan": f"{rnd.choice([10, 60, 90])}s", "group-by": by, **more}
        if not by:
            del body["group-by"]
        if rnd.random() < 0.3:
            body["generate"] = True
        documents.append({"title": name, "name": name, "status": "test", "correlation": body})

    order = rnd.sample(["RuleA", "RuleB", "RuleC", "RuleD"], 4)
    kind = rnd.choice([*MEASURES, "event_count", "temporal", "temporal_ordered", "temporal_ordered"])
    rules = order[: rnd.choice([2, 2, 3] if kind.startswith("temporal") else [1, 2])]
    by = rnd.sample(["User", "cs-host", "source.ip", "Site"], rnd.choice([0, 1, 1, 2, 3]))
    more = {"aliases": {"User": {rules[0]: "account.name"}}} if "User" in by and rnd.random() < 0.5 else {}
    if not kind.startswith("temporal"):
        more["condition"] = {rnd.choice(["gte", "gte", "gt", "lte", "eq"]): rnd.choice([2, 2, 3, 4])}
        if kind != "event_count":
            more["condition"]["field"] = "size"
        if kind == "value_percentile":
            more["condition"]["percentile"] = 90
    elif kind == "temporal" and rnd.random() < 0.3:
        more["condition"] = {rnd.choice(["gte", "lte", "eq"]): 1}
    correlate("Inner", kind, rules, by, **more)

    if rnd.random() < 0.6:
        by = [field for field in by if rnd.random() < 0.8]
        at_an_event = kind in ("event_count", "value_count") and {"gte", "gt"} & set(more["condition"])
        if at_an_event or (kind.startswith("temporal") and "condition" not in more):
            correlate("Outer", rnd.choice(["temporal", "temporal_ordered"]), rnd.sample(["Inner", order[3]], 2), by)
        else:
            correlate("Outer", "event_count", ["Inner"], by, condition={"gte": rnd.choice([1, 2])})
    return documents


def log(rnd: random.Random) -> list[dict]:
    """Events of both logs. Each comes with one of every type that no rule matches: the logs go on together."""
    types = ["AppOne", "SysmonRegistryAddDel", "SysmonRegistryValueSet", "Sysmon14"]
    events, time = [], START
    for id in range(rnd.choice([10, 20, 40])):
        time += rnd.choice([1, 1000, 2000, 5000, 9999, 10000, 20000, 60000])
        events += [{"event_type": t, "timestamp": time, "id": -1, "act": "none"} for t in types]
        event = {"timestamp": time, "id": id, "act": rnd.choice("abcd"), "size": rnd.choice([1, 2, 2.5, 7, "2", "x", None])}
        users = rnd.sample(["ana", "bob", None], 2)
        event |= {"User": users[0], "account": {"name": rnd.choice(["ana", "bob"])}, "cs-host": rnd.choice(["h1", "h2"])}
        event |= {"source": {"ip": rnd.choice(["10.0.0.1", "10.0.0.2"])}, "Site": rnd.choice([7, 8, "7"])}
        events.append({"event_type": "", **event})
    return events + [{"event_type": t, "timestamp": time + 3_600_000, "id": -1, "act": "none"} for t in types]


def canonical(time: int, name: str, shown: dict) -> tuple:
    texts = {k.replace("-", "_").replace(".", "_"): repr(round(float(v), 6) if isinstance(v, (int, float)) else v) for k, v in shown.items()}
    return time, name, tuple(sorted(texts.items()))


def nanoseconds(text: str) -> int:
    whole, _, rest = text.removesuffix("Z").partition(".")
    return int(datetime.datetime.fromisoformat(whole + "+00:00").timestamp()) * 1000 * NS + int(rest.ljust(9, "0") or 0)


# The last four are logs where an event ends several groups.
@pytest.mark.parametrize("seed", [*range(300), 1344, 1671, 2530, 3019])
def test_the_program_gives_the_alerts_of_the_reference(seed, tmp_path):
    rnd = random.Random(seed)
    documents, events = collection(rnd), log(rnd)
    source = {d["detection"]["selection"]["act"]: d["logsource"]["product"] for d in documents if "detection" in d}
    for event in events:
        if not event["event_type"]:
            event["event_type"] = "AppOne" if source[event["act"]] == "app" else rnd.choice(["SysmonRegistryAddDel", "Sysmon14"])
    program = check(VarpulisBackend().convert(SigmaCollection.from_dicts(documents)), tmp_path)
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    about = {"timestamp", "event_type", "rule", "act", "Computer", "Hostname"}
    found = [
        canonical(nanoseconds(a["timestamp"]), a["rule"], {k: v for k, v in a.items() if k not in about and not k.endswith("_act")})
        for a in alerts(program, str(path))
    ]
    expected = [canonical(time, name, shown) for name, time, shown in Reference(documents, events).alerts()]
    assert sorted(found) == sorted(expected)
