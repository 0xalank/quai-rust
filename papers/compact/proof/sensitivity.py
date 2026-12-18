"""Second outward-rounded evaluation, reusing only the local inclusion-exclusion.

The smoothed vector computes the extra matching successor owners by iterated
Bernoulli averaging. This avoids building a dense transition matrix.
"""
from math import comb, log2
import json
import coverage_bound as cb

D = 1 << 384


def sweep(p):
    t, O, d = 1 << p.l, 1 << p.u, 1 << (p.h+p.b)
    old = cb.LOCAL_CUTOFF
    # Clear the memoized table whenever the evaluation cutoff changes.
    cutoff = 48
    cb.local_terms.cache_clear()
    try:
        cb.LOCAL_CUTOFF = cutoff
        n, parts = cb.local_terms(tuple(p.c), p.e)
    finally:
        cb.LOCAL_CUTOFF = old
        cb.local_terms.cache_clear()
    space = O*(1 << p.b)*(t*n)**p.r
    tau_num = p.delta*space
    tau_den = 1 << (32+(space-1).bit_length())
    budgets = [2**(p.log_q+k) for k in (-4, 0, 1, 2)]
    qmax = 1
    while (comb(budgets[-1], qmax+1) << 210) > d**(qmax+1):
        qmax += 1

    def bound(up):
        def div(a, b):
            return (a+b-1)//b if up else a//b

        weighted = [[]]
        for j in range(1, min(cutoff, qmax)+1):
            row = []
            for v in range(1, j+1):
                a, b = parts[j, v]
                row.append(comb(j, v)*(t-1)**(j-v)*div(D*a, b))
            weighted.append(row)
        children = [0]
        for q in range(1, qmax+1):
            vec = [D]*(q+1)
            for _ in range(p.r):
                new = [0]*(q+1)
                smooth = vec
                for j in range(q, 0, -1):
                    if j <= cutoff:
                        new[j] = div(sum(x*y for x, y in zip(weighted[j], smooth[1:])), D*t**j)
                    elif up:
                        new[j] = D
                    # smooth[v] averages vec[v+K] with K ~ Bin(q-j,1/t)
                    smooth = [div((t-1)*x+y, t) for x, y in zip(smooth, smooth[1:])]
                vec = new
            children.append(div(sum(comb(q, j)*(O-1)**(q-j)*vec[j]
                                    for j in range(1, q+1)), O**q))

        for S in budgets:
            mass = div((d-1)*D, d)
            for _ in range(S.bit_length()-1):
                mass = div(mass*mass, D)
            total = 0
            for q in range(1, qmax+1):
                mass = div(mass*(S-q+1), q*(d-1))
                total += div(children[q]*mass, D)
            if up:
                total += div(comb(S, qmax+1)*D, d**(qmax+1))
            yield div(total*tau_num, tau_den)

    for S, lo, hi in zip(budgets, bound(False), bound(True)):
        assert 0 < lo <= hi <= D
        yield dict(profile=p.name, signatures=S, cutoff=cutoff, qmax=qmax,
                   lower=lo, upper=hi, scale_bits=384)


def run(suites, path=None):
    rows = []
    for p in suites:
        for row in sweep(p):
            print(row["profile"], row["signatures"], row["qmax"],
                  round(-log2(row["upper"]/D), 6), round(-log2(row["lower"]/D), 6),
                  flush=True)
            rows.append(row)
    if path:
        path.write_text("".join(json.dumps(x)+"\n" for x in rows))
    return rows
