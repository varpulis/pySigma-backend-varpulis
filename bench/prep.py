"""Give every line of the APT29 data its number `_n`, so an alert can be traced
back to the event that raised it. The rest is as recorded: the engine names each
event by its `EventID` and `Channel`."""

import json
import sys

src, dst = sys.argv[1], sys.argv[2]
with open(src) as f, open(dst, "w") as out:
    n = 0
    for line in f:
        if not line.strip():
            continue
        event = json.loads(line)
        event["_n"] = n
        out.write(json.dumps(event, separators=(",", ":")) + "\n")
        n += 1
print(f"{n} events", file=sys.stderr)
