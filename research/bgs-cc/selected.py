"""Summarize the second experiment and optionally bind each winner to q24_sets.csv."""
import csv
import json
import math
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

from screen import main as screen
from contextlib import redirect_stdout

out = Path(sys.argv[1])
profiles = defaultdict(list)
for line in (out / "selected.jsonl").open():
    record = json.loads(line)
    profiles[record["name"]].append(record)
assert len(profiles) == 4
if len(sys.argv) > 2:
    source = Path(sys.argv[2])
    with (out / "screen.csv").open("w", newline="") as dest, redirect_stdout(dest):
        screen(source)
    rows = source.read_text().splitlines()
    for winner in csv.DictReader((out / "screen.csv").open()):
        p = profiles[winner["constraint"]][0]
        assert "+".join(map(str, p["heights"])) == winner["heights"]
        assert p["w"] == int(winner["w"]) and len(p["sig"]) == 2 * int(winner["sig_B"])
        values = [p[k] for k in ("h", "k", "l", "r", "b", "u")]
        values.extend([" ".join(map(str, p["c"])), p["e"], p["delta"]])
        assert ",".join(map(str, values)) == rows[int(winner["csv_line"]) - 1].rsplit(",", 1)[0]

with (out / "selected.csv").open("w", newline="") as dest:
    writer = csv.writer(dest, lineterminator="\n")
    writer.writerow(["profile", "sig_B", "cache_B", "setup_ms", "sign_n", "sign_p50_ms",
                     "sign_p95_ms", "verify_n", "verify_p50_us", "verify_p95_us"])
    for name, records in profiles.items():
        assert [r["iteration"] for r in records] == list(range(31))
        assert len({r["pk"] for r in records}) == 1
        item = records[0]
        signs = sorted(r["sign_ns"] / 1e6 for r in records)
        verifies = sorted(t / 1e3 for r in records for t in r["verify_ns"])
        assert len(verifies) == 155
        writer.writerow([name, len(item["sig"]) // 2, item["cache_B"], item["setup_ns"] / 1e6,
                         len(signs), median(signs), signs[math.ceil(.95 * len(signs)) - 1],
                         len(verifies), median(verifies), verifies[math.ceil(.95 * len(verifies)) - 1]])
