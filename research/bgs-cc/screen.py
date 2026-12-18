"""Offline cost screen for pinned Blockstream q24 rows. No security estimate."""
import csv
import hashlib
import sys
from functools import cache
from pathlib import Path
from types import SimpleNamespace

from model import costs

SHA256 = "fb05eec071f78fc7a1863769ff7393432c26b379272f3fce5600e9c375240465"
# Illustrative limits in hash calls, in order of setup, cached signing, verification.
LIMITS = {
    "repeated-key": (300_000_000, 4_000_000, 1_400),
    "frequent-fresh": (100_000, 500_000, 1_600),
    "balanced-fresh": (650_000, 1_400_000, 1_300),
    "size-first": (5_000_000, 8_000_000, 5_000),
}


@cache
def wrappers(h, limits):
    # The top ten Merkle levels fit in 32 KiB. Lower layers are rebuilt.
    # For fixed total height and top, balanced lower heights minimize tree work.
    max_setup, max_sign, max_verify = limits
    choices = []
    for w, size in [(4, 68), (16, 35), (256, 18)]:
        for layers in (1, 2, 3):
            verify = layers * (size * w // 2 + 1) + h + 1
            if verify > max_verify:
                continue
            best = None
            for top in range(1, min(h - layers + 1, 22) + 1):
                if layers == 1 and top != h:
                    continue
                q, r = divmod(h - top, max(1, layers - 1))
                bottom = (q + 1,) * r + (q,) * (layers - 1 - r)
                setup = (1 << top) * (size * w + 2) - 1
                if setup > max_setup:
                    continue
                work = sum((1 << d) * (size * w + 2) - 1 for d in bottom)
                if top > 10:
                    work += (1 << (top - 10)) * (size * w + 2) - 1
                # Add an upper bound for our separately regenerated selected WOTS+ chains.
                work += layers * w * size
                if work <= max_sign:
                    item = (work, setup, bottom + (top,))
                    best = min(best, item) if best else item
            if best:
                choices.append((16 * layers * size, verify, w, *best))
    return sorted(choices)


def main(path):
    assert hashlib.sha256(path.read_bytes()).hexdigest() == SHA256
    winners = {}
    counts = {name: 0 for name in LIMITS}
    rows = 0
    with path.open() as f:
        for line, params in enumerate(csv.DictReader(f), 2):
            h = int(params["h"])
            if h > 24:
                continue
            rows += 1
            p = SimpleNamespace(**{k.lower(): int(v) for k, v in params.items()
                                   if k not in ("c", "cover_bits")}, w=16,
                                heights=[h], c=list(map(int, params["c"].split())))
            sig, sign, verify, setup, _, trials = costs(p)
            base_bytes = sig - 16 * 35
            base_verify = verify - (35 * 8 + h + 2)
            base_sign = sign - setup
            for label, limits in LIMITS.items():
                for size, checks, w, work, top, heights in wrappers(h, limits):
                    total = (base_bytes + size, base_sign + work, base_verify + checks,
                             top, line, w, "+".join(map(str, heights)), trials)
                    if total[1] <= limits[1] and total[2] <= limits[2]:
                        counts[label] += 1
                        if label not in winners or total < winners[label]:
                            winners[label] = total
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["constraint", "rows", "feasible_combinations", "sig_B", "sign_budget_used",
                     "approx_verify", "setup", "csv_line", "w", "heights", "expected_trials"])
    for label in LIMITS:
        writer.writerow([label, rows, counts[label], *winners[label]])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
