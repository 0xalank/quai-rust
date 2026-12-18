"""Check run completeness and summarize sequential timings. Standard library only."""
import csv
import math
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

out = Path(sys.argv[1])
samples = defaultdict(list)
keys = {}
for line in csv.DictReader((out / "raw.csv").open()):
    name = line.pop("profile")
    op = line.pop("operation")
    row = {k: int(v) for k, v in line.items()}
    pair = row["pk_bytes"], row["sig_bytes"]
    assert keys.setdefault(name, pair) == pair
    group = name, op, row["cut"], row["cache_bytes"], row["keys"]
    assert row["iteration"] == len(samples[group]) and row["ns"] > 0
    samples[group].append(row)

assert len(keys) == 12
assert {x: keys[x] for x in ["128-24", "128s", "128f", "ML-DSA-44"]} == {
    "128-24": (32, 2228), "128s": (32, 5956), "128f": (32, 15412),
    "ML-DSA-44": (1312, 2420)
}

def stats(rows):
    times = sorted(x["ns"] for x in rows)
    n = len(times)
    # Nearest rank for p95. A single observation is shown in the median column.
    return [n, median(times) / 1000, times[math.ceil(n * .95) - 1] / 1000 if n >= 20 else "",
            min(times) / 1000, max(times) / 1000]

with (out / "summary.csv").open("w", newline="") as dest:
    table = csv.writer(dest, lineterminator="\n")
    table.writerow(["profile", "operation", "cut", "cache_bytes", "keys", "pk_B", "sig_B",
                    "n", "median_us", "p95_us", "min_us", "max_us", "median_attempts"])
    for (name, op, cut, cache, n), rows in samples.items():
        table.writerow([name, op, cut, cache, n, *keys[name], *stats(rows),
                        median(x["attempts"] for x in rows) or ""])
    for name in keys:
        assert len(samples[name, "verify", 0, 0, 1]) == 155
        warm = [r for (p, op, cut, _, _), r in samples.items()
                if p == name and op == "sign" and cut == 0]
        assert len(warm) == 1
        target = 155 if name.startswith("ML") else 5 if name == "128-24" else 31
        assert len(warm[0]) == target

with (out / "qi.csv").open("w", newline="") as dest:
    table = csv.writer(dest, lineterminator="\n")
    table.writerow(["profile", "inputs", "distinct_keys", "pk_plus_sig_B", "total_B",
                    "cache_B", "setup_50_ms", "sign_once_ms", "verify_n",
                    "verify_p50_us", "verify_p95_us"])
    for name in ["ML-DSA-44", "ML-DSA-65", "split20", "short22", "split22", "wide19"]:
        setup, = [r[0]["ns"] for (p, op, _, _, _), r in samples.items()
                  if p == name and op == "qi_setup"]
        for n in (1, 5, 50):
            (cache, sign), = [(cache, r[0]["ns"]) for (p, op, _, cache, count), r in samples.items()
                              if p == name and op == "qi_sign" and count == n]
            check = stats(samples[name, "qi_verify", 0, 0, n])
            assert check[0] == 31
            entry = sum(keys[name])
            table.writerow([name, 50, n, entry, n * entry, cache,
                            setup / 1e6, sign / 1e6, *check[:3]])
