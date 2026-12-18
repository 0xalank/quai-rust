"""Independent cost accounting for ePrint 2026/2502. No security estimator."""
import csv
import json
import math
import sys
from fractions import Fraction
from types import SimpleNamespace

# Tables 6 and 7. Counts include the paper's WOTS+ verification approximation.
REFERENCE = {"128-24": (2228, 1243947910, 410), "128s": (5956, 2171383, 2326),
             "128f": (15412, 106242, 6524)}


def costs(p):
    poly = [1]
    for cap in p.c:
        new = [0] * (len(poly) + cap)
        for degree, count in enumerate(poly):
            for i in range(cap + 1):
                new[degree + i] += count
        poly = new
    t = 1 << p.l
    owners = 1 << p.u
    space = ((owners << p.b) * (t * poly[p.e]) ** p.r) ** p.k
    width = (space - 1).bit_length()
    eta = Fraction(space, 1 << width)
    q = (32 + p.h + width + 127) // 128
    trials = Fraction(1 << 32, p.delta) / eta
    j = t * (p.c[-1] + 3) - 1 + sum((2 << d) * v for d, v in enumerate(p.c[:-1]))
    regen = (p.k << p.b) * ((owners + (p.r - 1) * t) * j + owners) - 1
    bottom_sign = regen + trials + (q - 1) / eta
    bottom_verify = q + p.k * (p.b + p.u + p.r * (p.e + sum(p.c[:-1]) + p.l + 1)) + p.k - 1
    wlen = {4: 68, 16: 35, 256: 18}[p.w]
    trees = [(1 << h) * (wlen * p.w + 2) - 1 for h in p.heights]
    size = 20 + 16 * (p.k * (p.b + p.u + p.r * (p.l + 1)) + len(trees) * wlen + p.h)
    sign = math.ceil(bottom_sign + sum(trees) + 2)
    verify = bottom_verify + len(trees) * (wlen * p.w // 2 + 1) + p.h + 1
    return size, sign, verify, trees[-1], regen, round(float(trials), 2)


def main(path):
    seen = set()
    rows = csv.writer(sys.stdout, lineterminator="\n")
    rows.writerow(["profile", "sig_B", "model_cold_sign", "model_verify", "top_tree",
                   "regeneration", "expected_trials"])
    with open(path) as f:
        for line in f:
            p = SimpleNamespace(**json.loads(line))
            if p.name in seen:
                continue
            seen.add(p.name)
            result = costs(p)
            assert result[0] * 2 == len(p.sig)
            if p.name in REFERENCE:
                assert result[:3] == REFERENCE[p.name], (p.name, result)
            rows.writerow([p.name, *result])
    assert set(REFERENCE) <= seen


if __name__ == "__main__":
    main(sys.argv[1])
