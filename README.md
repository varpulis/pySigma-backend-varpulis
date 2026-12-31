# pySigma-backend-varpulis

A [pySigma](https://github.com/SigmaHQ/pySigma) backend that turns Sigma rules,
correlation rules included, into [VPL](https://www.varpulis-cep.com/docs/language/overview),
the rule language of the Varpulis detection engine. The output is a program you
can run as it is: offline against a file of events with `varpulis simulate`, or
on a NATS bus as a detect unit of [Vejas](https://vejas.dev).

Correlation is the part worth looking at. Sigma's correlation rules
(`temporal_ordered`, `temporal`, `event_count`, `value_count`...) are converted by
a handful of backends, each into a query over stored events that buckets
time. Here they become what a streaming engine does natively: a `temporal_ordered`
correlation is a sequence matched as events arrive, in the time the logs carry,
and its state survives a restart when it runs in Vejas. Ten failed logons and
then a success raise their alert at the success.

## Install and convert

```bash
pip install sigma-cli pysigma-backend-varpulis
sigma convert -t varpulis rules/                 # a VPL program on stdout
sigma convert -t varpulis -f vejas rules/        # the same, bound to a NATS bus
```

`pip install git+https://github.com/varpulis/pySigma-backend-varpulis` gives
the latest commit instead of the release.

The generated programs run on Varpulis 0.13.0 and later: `cargo install
varpulis-cli`, or a binary from its
[releases](https://github.com/varpulis/varpulis/releases).

Of the 3 760 rules of the SigmaHQ repository (2026-09-22), 3 651 convert as they
are and 107 more, which are keyword searches, with `-O keyword_field=message`.
The last two have a placeholder (`%known_cdcs%`), which takes its values from a
processing pipeline. Every generated program passes `varpulis check`, the
engine's parser and semantic validator, without a warning, and so does the
program of all of them together.

What the programs catch is tested as well. In [`bench/`](bench/), the 2 398
Windows rules that convert run as one program over the 196 081 events of the
MITRE ATT&CK Evaluations APT29 round (day 1). They raise 2 834 alerts from 82
rules, and for every rule these are the same events that an independent Sigma
engine finds (pySigma's SQLite backend, the one Zircolite runs on). With
Varpulis 0.12.0 the run took 26 s on one core of a laptop of 2016.

## What a rule becomes

[SigmaHQ's rule for PsExec](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_psexec_execution.yml)
(by omkar72), without its description:

```yaml
title: Psexec Execution
id: 730fc21b-eaff-474b-ad23-90fd265d4988
tags:
    - attack.execution
    - attack.lateral-movement
    - attack.t1569
    - attack.t1021
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        - Image|endswith: '\psexec.exe'
        - OriginalFileName: 'psexec.c'
    condition: selection
level: medium
```

```vpl
# Psexec Execution
# sigma 730fc21b-eaff-474b-ad23-90fd265d4988 level medium
stream PsexecExecution = SysmonProcessCreate
    .where(ends_with(lower(Image), '\psexec.exe') or lower(OriginalFileName) == 'psexec.c')
    .emit(
        rule: 'Psexec Execution',
        sigma_id: '730fc21b-eaff-474b-ad23-90fd265d4988',
        level: 'medium',
        mitre: 'T1569,T1021',
        Image: Image,
        OriginalFileName: OriginalFileName,
        Computer: Computer,
        Hostname: Hostname,
        User: User,
        CommandLine: CommandLine,
        ParentImage: ParentImage,
        ParentCommandLine: ParentCommandLine
    )
```

The fields after the rule's own are the ones an analyst needs to act on a
process alert; one the event does not carry is left out of the alert.

Rename `PsExec.exe` to `svcupdate.exe`, change the name in its PE header, and
that rule goes quiet. The behaviour does not change though (an SMB connection,
then a process that `services.exe` starts on the target), and that is a two-rule
correlation:

```yaml
correlation:
    type: temporal_ordered
    rules:
        - smb_connection     # DestinationPort: 445
        - service_child      # ParentImage|endswith: '\services.exe'
    timespan: 2m
```

```vpl
stream LateralMovementOverSMBJudgedOnBehaviour = SmbConnection as a
    -> ServiceChild as b
    .within(2m)
    .latest()
    .watermark(out_of_order: 1h)
    .emit(
        rule: 'Lateral movement over SMB, judged on behaviour',
        level: 'critical',
        SmbConnection_Hostname: a.Hostname,
        ServiceChild_Hostname: b.Hostname,
        ServiceChild_CommandLine: b.CommandLine
        # ... and the other context fields of both events
    )
```

`.latest()` gives one alert for a process, about the last connection before it.
`.watermark()` is for [a log that is late](#when-a-correlation-alerts), and delays
nothing.

Both files are in [`tests/rules`](tests/rules), and
[`tests/test_on_varpulis.py`](tests/test_on_varpulis.py) runs them through the
engine: the file name rule fires on PsExec and stays silent on the renamed
copy, the correlation catches the renamed copy across the two hosts.

## How things map

| Sigma | VPL |
|---|---|
| a value (case-insensitive, as Sigma specifies) | `lower(Field) == 'value'` |
| `startswith`, `endswith`, `contains` | `starts_with(lower(F), '...')` and friends |
| `cased` | the same without `lower()` |
| wildcards inside a value | `regex_match(F, '(?is)^...$')` |
| `re` (with `i`, `m`, `s`) | `regex_match(F, '(?i)...')` |
| a number, or a text that writes one | `to_float(F) == 4625`: some shippers log `4625`, others `"4625"` |
| `true`, `false` | `lower(to_string(F)) == 'true'`, for the boolean and for the text |
| `gt`, `gte`, `lt`, `lte` | `to_float(F) >= 1000` |
| a list of values | `lower(F) in ['a', 'b']`, `to_float(F) in [4624, 4625]` |
| `null`, `exists` | `is_null(F)`, `not is_null(F)` |
| `cidr` | the prefixes of the network: `starts_with(lower(F), '10.')`, or an `or` of several |
| `fieldref` (and with `startswith`, `endswith`, `contains`) | `F == G`, `contains(F, G)` |
| a field name that is not an identifier (`cs-uri-query`) | `` `cs-uri-query` `` |
| keywords (a value with no field), with `-O keyword_field=message` | `contains(lower(message), 'value')` |
| `temporal_ordered` | a sequence `A as a -> B where g == a.g as b`, `.within(T)`, `.latest()` |
| `temporal` | a pattern `A as a and B as b within T partition by key`, read with `.latest()`; with a `condition` on the number of rules (`gte: 2` of three), the distinct rules seen per group in a window of the timespan |
| `event_count`, `value_count` | `.partition_by(key).window(T).aggregate(count: count())`, or `count_distinct(value)` |
| `value_sum`, `value_avg`, `value_median`, `value_percentile` | the same with `sum(value)`, `avg(value)`, `median(value)`, `percentile(value, 0.95)` |
| an `event_count` or a `value_count` of at least N that a `temporal_ordered` or a `temporal` refers to | a sequence of N events |
| a `group-by` of several fields | `.select(key: [User, Host])`, then `.partition_by(key)` |
| several rules in a count | `merge(A, B)`, each with its `aliases` |
| `generate: true` | the rule is two streams: `NameEvents`, which correlations read, and `Name`, which raises its alerts |

Values are written as single-quoted VPL strings, which are raw: a backslash
is only a backslash, so `'\AppData\Local\Temp\'` goes through exactly as the
rule wrote it, and `''` stands for a quote.

A condition on a field the event does not carry is false, and `not` of it is
true, so `selection and not filter` keeps an event that lacks the filter's
field. Look there first when a converted rule and your SIEM do not raise the same
alerts.

A number or a boolean is found whether the log writes it as such or as a text,
and so is a pattern of digits (`|startswith: '46'` finds the number `4624`).
Other patterns, and regular expressions, read texts.

The event type comes from the log source. Windows categories take the names
`varpulis simulate` gives Sysmon events (`SysmonProcessCreate`,
`SysmonNetworkConnect`, ...). A category that covers several Sysmon events
reads all of them: `registry_event` is events 12, 13 and 14, as in pySigma's
Sysmon pipeline, so the rule reads
`merge(SysmonRegistryAddDel, SysmonRegistryValueSet, Sysmon14)`. The
PowerShell categories are one event of their channel: `ps_script` reads
`WindowsPowershell` and tests its `EventID`, 4104. Any other log source is its
product and service or category in CamelCase (`WindowsSecurity`,
`LinuxProcessCreation`, `Proxy`). `-O event_type=MyEvents` forces one type for
every rule.

Every alert from a Windows log source says which machine it came from:
`Computer`, or `Hostname`, whichever the event carries. A field with a name the
alert has already (`level`, `rule`, `count`...) is numbered: `level_2`.

## When a correlation alerts

Everything is judged in the time the events carry.

| Correlation | The alert comes | Its time | One burst gives |
|---|---|---|---|
| `temporal_ordered`, `temporal` | with the event that completes it | that event's | one alert |
| a count (`event_count`, `value_count`, `value_sum`...), or a `temporal` with a `condition` on the number of its rules | when the window ends: with the next event of the log source past it, of any group | the last instant of the window | one alert per group and window |
| a `temporal_ordered` or a `temporal` over an `event_count` or a `value_count` of at least N: ten failed logons, then a success | with the event that completes it: the success | that event's | one alert, for ten failures as for twenty |
| the same over another count: a `value_sum`, a condition other than `gte` and `gt`, more than 100 events or 20 values | when the window of that count ends, or with the event if it comes after | the later of the two | one alert for each event of the other rules |

- **A window belongs to a group.** It opens on the group's first event and holds
  the timespan, so a burst that lasts past its end is counted in two parts. The
  count that a sequence refers to (ten failures, then a success) has no such
  limit: it is any ten events within the timespan.
- **A window ends in the time of its log source**, which every event of that
  source moves. A count over rules of several log sources tells its result once
  each source it has heard from has gone past the end.
- **A log may be late.** Events are judged in the time they carry, in whatever
  order the logs are read. A `temporal_ordered` or a `temporal` still alerts when
  a whole log source is read hours behind the others: with the event that was
  missing, as soon as it is read. An event that comes behind others of its own
  source, as from a laptop back online, counts for an hour; `-O out_of_order=4h`
  makes that four. A count waits for each source it has heard from, and leaves out
  an event that comes behind others of its own source once its window has ended.
- **There is no window without an event.** `lt: 3` holds for a group with one
  or two events. A condition that never holds, such as `eq: 0`, is refused.
- **An event without a value** (the field is missing, or null) for a field of
  the `group-by` belongs to no group. Without a value for the field that a
  correlation counts or sums, it is left out; sums, averages, medians and
  percentiles read numbers, and texts that write one.
- **Groups and counts of values** take each value as the log writes it: the
  number `7` and the text `"7"` are two, and so are `Ana` and `ana`.
- **A `temporal_ordered` starts from the last event of its first rule**: A, A, B
  gives one alert. With three rules, A, B, A, B, C gives one too, with the last A
  and the B after it.
- **A `temporal` tells each closest group of its rules**: A, B gives one alert,
  and A, B, A gives two, since the second A is close to the same B. A, A, B gives
  one, with the second A, and so does B, A, A, with the first.
- **An event that matches several rules** counts once in a count, can stand for
  several rules of a `temporal`, and takes one step of a `temporal_ordered`.
- **A count that is known when its window ends** is held against the first and
  the last event it counts: `temporal_ordered` asks that the other event is not
  before the first, and is within the timespan of the last.

## Options

| Option | Default | Meaning |
|---|---|---|
| `-O event_type=X` | from the log source | read every rule from event type `X` |
| `-O keyword_field=F` | none | the field that holds the log line, where keywords are searched |
| `-O out_of_order=4h` | `1h` | for how long a `temporal_ordered` or a `temporal` takes an event that comes behind others of its own log source; `0` for not at all |
| `-O dots=flat` | `nested` | read `id.orig_h` as one flat key instead of a path into nested objects |
| `-O subject_prefix=P` (`-f vejas`) | `logs` | event type `T` is read from the subject `P.T` |
| `-O alert_subject=S` (`-f vejas`) | `alerts.sigma` | where alerts are published |

## What does not convert, and why

- **Keyword detections** (a value with no field), unless you name the field
  that holds the log line with `-O keyword_field=message`. An event has no
  text of all its fields to search.
- **PCRE-only regular expressions.** The engine uses Rust's `regex`, which
  matches in linear time whatever the input and so has no look-around and no
  back-references. The conversion refuses such a rule and says which construct
  it met, rather than emitting a pattern that would never compile.
- **A dotted field name is a path**: `process.parent.name` reads nested
  objects. If your events carry flat keys with dots in them (Zeek's JSON
  writes `id.orig_h` that way), pass `-O dots=flat`.
- **Placeholders** (`|expand`) that no processing pipeline gives a value to, and
  parts of a timestamp (`|hour`, `|day`...).
- **A correlation condition that combines rules** (`condition: a and not b`).
  One on their number (`gte: 2`) converts.
- **A `temporal_ordered` that asks for some of its rules only**, a rule named
  twice in a count or in a `temporal`, and a condition that never holds.
- **A field that a correlation does not have**: a correlation over another one
  reads the fields of its `group-by`, and no others.

Correlation rules may come in any order, a directory included: the backend
converts every rule after the rules it refers to. (pySigma's own sort can
leave a correlation ahead of its rules, and every backend then fails with
"Conversion result not available".)

## Testing a conversion on your own logs

```bash
sigma convert -t varpulis my_rules/ > rules.vpl
varpulis check rules.vpl
varpulis simulate -p rules.vpl -e events.jsonl
```

Each JSON line is one event. The events of the Windows logs (`EventID` and
`Channel`) need nothing more: each is read by the name that the rules give it.
Anything else needs a `"type"` naming the event type the rule reads. An event
also needs its time (`@timestamp`, or another of the
[fields a time is read from](https://www.varpulis-cep.com/docs/language/syntax.html#the-time-of-an-event)),
since sequences and windows are judged in the time the events carry.

A rule on a Sysmon category reads that event by its own name
(`SysmonProcessCreate`), and so does one on `service: sysmon` that tests the
`EventID`. A rule on another log reads it whole, by the name of its channel.
These are the names to give where a shipper sends each log to its own subject:

| Channel | Event type |
|---|---|
| `Security` | `WindowsSecurity` |
| `System` | `WindowsSystem` |
| `Microsoft-Windows-PowerShell/Operational` | `WindowsPowershell` |
| `Windows PowerShell` | `WindowsPowershellClassic` |
| `Microsoft-Windows-WMI-Activity/Operational` | `WindowsWmi` |

and so on, after the channel's Sigma service.

## Development

```bash
pip install -e '.[test]'
VARPULIS_BIN=/path/to/varpulis pytest
```

Without a `varpulis` binary the engine tests are skipped, and pytest says so.

## License

MIT.
