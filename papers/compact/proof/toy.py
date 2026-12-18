"""Exhaust the two-history, two-layer K=1 toy graph and compare the recursion.

No cryptographic primitive is evaluated. Positions are symbolic. Each source,
edge step, join and guarded successor is instantiated before opening any route.
"""
from collections import Counter
from fractions import Fraction as F
from itertools import product
from math import comb

O, L, layers = 2, 2, 2
t = 2**L
words = [x for x in product((0, 1), repeat=L+1) if sum(x) == 1]
N = len(words)
rules = []
public = 0
nodes = {}


def node(key):
    return nodes.setdefault(key, 1 << len(nodes))


def graph():
    global public
    for i in reversed(range(layers)):
        for owner in range(t if i else O):
            addr = i, owner
            row = []
            for x in range(t):
                g = node((addr, "guard", x, 0))
                end = node((addr, "guard", x, 1))
                rules.append((g, end))
                leaf = node((addr, "leaf", x))
                child = node(((i+1, x), "root")) if i+1 < layers else 0
                rules.append((end | child, leaf))
                row.append(leaf)
            for d in reversed(range(L)):
                ends = []
                for j, start in enumerate(row):
                    nodes[addr, d, j, 0] = start
                    end = node((addr, d, j, 1))
                    rules.append((start, end))
                    ends.append(end)
                row = []
                for j in range(len(ends)//2):
                    out = node((addr, "join", d, j) if d else (addr, "root"))
                    rules.append((ends[2*j] | ends[2*j+1], out))
                    row.append(out)
            public |= row[0]


def opening(owner, path):
    supplied = 0
    for i, (x, e) in enumerate(path):
        addr = i, owner
        supplied |= nodes[addr, "guard", x, 1-e[-1]]
        for d in range(L):
            sib = (x >> (L-1-d)) ^ 1
            supplied |= nodes[addr, d, sib, 1-e[d]]
        owner = x
    return supplied


def close(mask):
    mask |= public
    for needs, out in rules:
        if (mask & needs) == needs:
            mask |= out
    return mask


def binom(n, x, k):
    if not 0 <= k <= n:
        return F(0)
    return comb(n, k)*x**k*(1-x)**(n-k)


def transfer(q, local):
    val = [F(1)]*(q+1)
    for _ in range(layers):
        val = [sum(binom(j, F(1,t), v)*F(*local[j, v]) *
                   binom(q-j, F(1,t), k)*val[v+k]
                   for v in range(1, j+1) for k in range(q-j+1))
               for j in range(q+1)]
    return sum(binom(q, F(1,O), j)*x for j, x in enumerate(val))


def run(local_terms):
    graph()
    routes = [opening(o, path) for o in range(O)
              for path in product(product(range(t), words), repeat=layers)]
    n, local = local_terms((1,)*(L+1), 1)
    assert n == N
    for q in (1, 2):
        frequencies = Counter()
        for hist in product(routes, repeat=q):
            disclosed = 0
            for item in hist:
                disclosed |= item
            direct = close(disclosed)
            separate = 0
            for item in hist:
                separate |= close(item)
            assert direct == separate
            frequencies[direct] += 1
        hits = sum(freq * sum((r & mask) == r for r in routes)
                   for mask, freq in frequencies.items())
        trials = len(routes)**(q+1)
        assert F(hits, trials) == transfer(q, local)
        print(f"Toy graph, {q} histories, {hits}/{trials} = {F(hits, trials)}")


if __name__ == "__main__":
    from coverage_bound import local_terms
    run(local_terms)
