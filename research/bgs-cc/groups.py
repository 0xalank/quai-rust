"""Summarize same-policy receive commitments separately from address grouping."""
import csv
import math
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

out = Path(sys.argv[1])
groups = defaultdict(list)
for r in csv.DictReader((out / "groups-raw.csv").open()):
    name = r.pop("profile")
    row = {k: int(v) for k, v in r.items()}
    groups[name, row["keys"]].append(row)

with (out / "groups.csv").open("w", newline="") as f:
    table = csv.writer(f, lineterminator="\n")
    table.writerow(["profile", "locks", "keys", "witness_B", "setup_keys",
                    "setup_total_ms", "sign_once_ms", "verify_n", "verify_p50_us", "verify_p95_us"])
    for (name, n), rows in groups.items():
        assert [r["iteration"] for r in rows] == list(range(31))
        first = rows[0]
        times = sorted(r["verify_ns"] for r in rows)
        for k in ("sign_ns", "setup_ns", "witness_B", "distinct_locks", "keys_generated"):
            assert all(r[k] == first[k] for r in rows)
        count = first["distinct_locks"]
        assert count == 50
        entry = {"ML-DSA-44": 3732, "split20": 2564, "short22": 3140,
                 "wide19": 1908, "tree19": 1908}[name]
        assert first["witness_B"] == 3 + 34 * count + entry * n
        table.writerow([name, count, n, first["witness_B"], first["keys_generated"],
                        first["setup_ns"] / 1e6, first["sign_ns"] / 1e6, len(times),
                        median(times) / 1e3, times[math.ceil(.95 * len(times)) - 1] / 1e3])
assert len(groups) == 11
