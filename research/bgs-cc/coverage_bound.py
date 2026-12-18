"""Reproduce the K=1 forward-coverage calculation of Ren & Yu, Eqs. 21–28, 31.

Only for the fixed local test profiles. This does not evaluate the security of
the SHA-256 instantiation, the signature wrapper or the combined protocol.
"""

from collections import Counter
from functools import cache
import json
from math import comb, log2
import sys
from types import SimpleNamespace

SCALE = 1 << 320
LOCAL_CUTOFF = 24


@cache
def local_terms(c, e):
    """Group inclusion-exclusion terms by (A,D), evaluate with integers."""
    @cache
    def ways(caps, degree):
        if degree < 0 or degree > sum(caps):
            return 0
        if not caps:
            return int(degree == 0)
        return sum(ways(caps[1:], degree-v) for v in range(caps[0]+1))

    n = ways(c, e)
    t = 1 << (len(c)-1)
    hist = Counter()

    def collect(i, constraints, free, remaining, d, sign):
        if i == len(c):
            # Sum over all target digits outside S at once. They affect
            # multiplicity only, because their capacities stay unconstrained.
            a = ways(constraints, e)
            if a:
                hist[a, d] += sign*ways(free, remaining)
            return
        # i outside S. Diverging at this level supplies this sibling.
        weight = t >> (i+1)
        increment = weight*ways(tuple(sorted(constraints+c[i:])), e)
        collect(i+1, tuple(sorted(constraints+(c[i],))), tuple(sorted(free+(c[i],))),
                remaining, d+increment, sign)
        # i inside S. Zero target digits imply A=0, which vanishes for v>=1.
        for digit in range(1, min(remaining, c[i])+1):
            collect(i+1, tuple(sorted(constraints+(digit-1,))), free,
                    remaining-digit, d, -sign)

    collect(0, (), (), e, 0, 1)
    terms = [(a, d, h) for (a, d), h in hist.items() if h]
    local = {}
    for m in range(1, LOCAL_CUTOFF+1):
        for v in range(1, m+1):
            num = sum(h*a**v*d**(m-v) for a, d, h in terms)
            den = n**(m+1)*(t-1)**(m-v)
            assert 0 <= num <= den
            local[m, v] = num, den
    num, den = local[1, 1]
    assert n*num == den
    return n, local


def interval(p):
    assert p.k == 1 and p.l == len(p.c)-1
    n, exact = local_terms(tuple(p.c), p.e)
    t, owners, buckets = 1 << p.l, 1 << p.u, 1 << p.b
    d = buckets << p.h
    q_total = 1 << p.log_q
    limit = 100 if q_total > 2*d else 64
    space = buckets*owners*(t*n)**p.r
    tau_num = p.delta*space
    tau_den = 1 << (32+(space-1).bit_length())
    bins = [[comb(q, v)*(t-1)**(q-v) for v in range(q+1)] for q in range(limit+1)]

    def bound(up):
        # All operations below are positive. Round fixed-point integer
        # divisions outward. Keep the inclusion-exclusion above exact.
        def div(a, b):
            return (a+b-1)//b if up else a//b

        local = {key: div(num*SCALE, den) for key, (num, den) in exact.items()}
        mass = div((d-1)*SCALE, d)
        for _ in range(p.log_q):
            mass = div(mass*mass, SCALE)
        avg = 0
        for q in range(1, limit+1):
            # Bin(Q, 1/d), including independent bottom address and bucket.
            mass = div(mass*(q_total-q+1), (d-1)*q)
            rows = []
            for j in range(1, q+1):
                row = [0]*q
                if j <= LOCAL_CUTOFF or up:
                    for v in range(1, j+1):
                        weight = bins[j][v]*(local[j, v] if j <= LOCAL_CUTOFF else SCALE)
                        for k, b in enumerate(bins[q-j]):
                            row[v+k-1] += weight*b
                rows.append([div(x, t**q) for x in row])
            vec = [SCALE]*q
            for _ in range(p.r):
                vec = [div(sum(a*b for a, b in zip(row, vec)), SCALE) for row in rows]
            child = div(sum(comb(q, j)*(owners-1)**(q-j)*vec[j-1]
                            for j in range(1, q+1)), owners**q)
            if q == 1:
                assert abs(child-SCALE//(owners*(t*n)**p.r)) <= 2
            avg += div(child*mass, SCALE)
        if up:
            avg += div(comb(q_total, limit+1)*SCALE, d**(limit+1))
        return div(avg*tau_num, tau_den)

    lo, hi = bound(False), bound(True)
    assert 0 < lo <= hi <= SCALE
    return lo, hi


def main(paths):
    seen = set()
    for path in paths:
        with open(path, encoding="utf8") as f:
            for line in f:
                p = SimpleNamespace(**json.loads(line))
                if p.name in seen:
                    continue
                if p.name == "tree18":
                    p.log_q = 24
                elif p.suite not in (20, 21, 22, 23):
                    continue
                seen.add(p.name)
                lo, hi = interval(p)
                print(json.dumps(dict(profile=p.name, log_q=p.log_q, rho_lower_num=lo,
                                      rho_upper_num=hi, denominator_power=320,
                                      coverage_bits_approx=-log2(hi/SCALE),
                                      relative_width=(hi-lo)/lo)), flush=True)
    if not seen:
        raise SystemExit("no matching vectors")


if __name__ == "__main__":
    main(sys.argv[1:])
