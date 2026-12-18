#!/usr/bin/env python3
"""Check local QBG1 JSONL vectors using only the Python standard library.

The input supplies trusted research parameters. The BGS-CC verifier follows
Ren and Yu, ePrint 2026/2502, sections 4.2–4.4, Algorithm 3. The context,
addresses, SHA-256 calls and WOTS+ wrapper are specific to this experiment.
"""

import argparse
import json
import math
import struct
from functools import cache
from hashlib import sha256
from io import BytesIO
from types import SimpleNamespace


@cache
def count(caps, total):
    """Number of suffixes summing to total, including the empty suffix."""
    if not caps:
        return int(total == 0)
    return sum(count(caps[1:], total - x) for x in range(min(caps[0], total) + 1))


def unrank(caps, total, rank):
    word = []
    while caps:
        for x in range(min(caps[0], total) + 1):
            completions = count(caps[1:], total - x)
            if rank < completions:
                word.append(x)
                total -= x
                caps = caps[1:]
                break
            rank -= completions
        else:
            raise ValueError("invalid constant-sum rank")
    return word


def decode(p, prefix, message, counter):
    caps = tuple(p.c)
    n = count(caps, p.e)
    radices = ([1 << p.b, 1 << p.u] + [1 << p.l, n] * p.r) * p.k
    size = math.prod(radices)
    width = (size - 1).bit_length()
    bits = 32 + p.h + width
    blocks = b"".join(
        sha256(prefix + b"\x21" + message + counter + i.to_bytes(4, "big")).digest()[:16]
        for i in range((bits + 127) // 128)
    )
    encoded = int.from_bytes(blocks, "big") >> (8 * len(blocks) - bits)
    high, rank = divmod(encoded, 1 << width)
    y, index = divmod(high, 1 << p.h)
    if y >= p.delta or rank >= size:
        return None

    digits = []
    for radix in reversed(radices):
        rank, x = divmod(rank, radix)
        digits.append(x)
    routes = []
    for _ in range(p.k):
        bucket, owner = digits.pop(), digits.pop()
        layers = []
        for _ in range(p.r):
            slot = digits.pop()
            layers.append((owner, slot, unrank(caps, p.e, digits.pop())))
            owner = slot
        routes.append((bucket, layers))
    return index, routes


def node(prefix, role, value, *, index, coord=0, bucket=0, layer=0, depth=0,
         owner=0, pos=0, step=0):
    # QBG1 stores bits 64 and 65 of the tree index above the 6-bit coordinate.
    address = struct.pack(
        ">BBHBBHIQH", role, coord | ((index >> 64) << 6), bucket, layer,
        depth, owner, pos, index & ((1 << 64) - 1), step,
    )
    return sha256(prefix + address + value).digest()[:16]


def chain(prefix, role, value, start, end, **address):
    for step in range(start, end):
        value = node(prefix, role, value, step=step, **address)
    return value


def ordered(pos, value, sibling):
    return sibling + value if pos & 1 else value + sibling


def path(prefix, role, value, pos, siblings, **address):
    for depth, sibling in enumerate(siblings, 1):
        value = node(prefix, role, ordered(pos, value, sibling),
                     pos=pos >> 1, depth=depth, **address)
        pos >>= 1
    return value


def bottom(p, prefix, index, routes, read):
    roots = []
    for coord, (bucket, layers) in enumerate(routes):
        buckets = [read(16) for _ in range(p.b)]
        owners = [read(16) for _ in range(p.u)]
        records = [[read(16) for _ in range(p.l + 1)] for _ in layers]
        base = dict(index=index, coord=coord, bucket=bucket)
        value = None
        for i in reversed(range(p.r)):
            owner, slot, e = layers[i]
            address = dict(base, layer=i, owner=owner)
            guard = chain(prefix, 2, records[i][0], p.c[-1] - e[-1], p.c[-1],
                          pos=slot, **address)
            if value is None:
                value = node(prefix, 2, guard, step=p.c[-1], pos=slot, **address)
            else:
                value = node(prefix, 3, guard + value, pos=slot, **address)
            pos = slot
            for d in reversed(range(p.l)):
                cap = p.c[d]
                child = chain(prefix, 4, value, 0, cap, pos=pos, depth=d, **address)
                sibling = chain(prefix, 4, records[i][d + 1], cap - e[d], cap,
                                pos=pos ^ 1, depth=d, **address)
                value = node(prefix, 5, ordered(pos, child, sibling), pos=pos >> 1,
                             depth=d, **address)
                pos >>= 1
        value = path(prefix, 6, value, layers[0][0], owners, **base)
        roots.append(path(prefix, 7, value, bucket, buckets, index=index, coord=coord))

    def reduce_interval(lo, hi):
        if lo + 1 == hi:
            return roots[lo]
        mid = (lo + hi) // 2
        pair = reduce_interval(lo, mid) + reduce_interval(mid, hi)
        return node(prefix, 8, pair, index=index, owner=lo, pos=hi)

    return reduce_interval(0, p.k)


def wots_digits(value, w):
    bits = w.bit_length() - 1
    digits = [(byte >> shift) & (w - 1) for byte in value
              for shift in range(8 - bits, -1, -bits)]
    checksum = sum(w - 1 - d for d in digits)
    max_sum = len(digits) * (w - 1)
    check_digits = []
    while max_sum:
        checksum, digit = divmod(checksum, w)
        check_digits.append(digit)
        max_sum //= w
    return digits + check_digits[::-1]


def check_profile(p):
    if not (0 < p.k <= 64 and p.r > 0 and p.w in (4, 16, 256)
            and len(p.c) == p.l + 1 and 0 <= p.e <= sum(p.c)
            and 1 <= p.delta <= 1 << 32 and 0 < p.h <= 66
            and sum(p.heights) == p.h and min(p.heights) > 0):
        raise ValueError(f"invalid profile {p.name}")


def verify(p, pk, msg, sig):
    wlen = len(wots_digits(bytes(16), p.w))
    words = 1 + p.k * (p.b + p.u + p.r * (p.l + 1)) + len(p.heights) * wlen + p.h
    if len(pk) != 32 or len(msg) != 32 or len(sig) != 4 + 16 * words:
        return False
    read = BytesIO(sig).read
    prefix = b"QBG1" + bytes([p.suite]) + pk[:16] + bytes(43)
    message = sha256(prefix + b"\x20" + read(16) + pk[16:] + msg).digest()
    decoded = decode(p, prefix, message, read(4))
    if decoded is None:
        return False
    index, routes = decoded
    value = bottom(p, prefix, index, routes, read)
    for layer, height in enumerate(p.heights):
        index, leaf = divmod(index, 1 << height)
        address = dict(index=index, layer=layer)
        endpoints = b"".join(
            chain(prefix, 10, read(16), digit, p.w - 1, owner=i, pos=leaf, **address)
            for i, digit in enumerate(wots_digits(value, p.w))
        )
        value = node(prefix, 11, endpoints, pos=leaf, **address)
        value = path(prefix, 12, value, leaf, (read(16) for _ in range(height)), **address)
    return not read(1) and value == pk[16:]


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def mutations(p, pk, msg, sig):
    yield "message", pk, flip(msg, 0), sig
    yield "seed", flip(pk, 0), msg, sig
    yield "root", flip(pk, 16), msg, sig
    yield "truncated", pk, msg, sig[:-1]
    yield "extended", pk, msg, sig + b"\0"
    yield "R", pk, msg, flip(sig, 0)
    yield "counter", pk, msg, flip(sig, 19)
    offset = 20
    for name, words in [("bucket path", p.b), ("owner path", p.u),
                        ("guard", 1), ("sibling", p.l)]:
        if words:
            yield name, pk, msg, flip(sig, offset)
            offset += words * 16
    offset = 20 + 16 * p.k * (p.b + p.u + p.r * (p.l + 1))
    wlen = len(wots_digits(bytes(16), p.w))
    for j, height in enumerate(p.heights):
        yield f"WOTS+ {j}", pk, msg, flip(sig, offset)
        offset += 16 * wlen
        yield f"auth {j}", pk, msg, flip(sig, offset)
        offset += 16 * height


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vectors", type=argparse.FileType("r", encoding="utf-8"))
    args = parser.parse_args()
    valid = rejected = 0
    for line in args.vectors:
        p = SimpleNamespace(**json.loads(line))
        check_profile(p)
        pk, msg, sig = map(bytes.fromhex, (p.pk, p.msg, p.sig))
        if not verify(p, pk, msg, sig):
            raise SystemExit(f"{p.name} rejected its valid vector")
        valid += 1
        cases = []
        for case, key, message, signature in mutations(p, pk, msg, sig):
            if verify(p, key, message, signature):
                raise SystemExit(f"{p.name} accepted a mutation ({case})")
            cases.append(case)
        rejected += len(cases)
        print(f"{p.name} verified {len(sig)} B, rejected {len(cases)} ({', '.join(cases)})")
    if not valid:
        raise SystemExit("empty vector file")
    print(f"verified {valid} vectors, rejected {rejected} mutations")


if __name__ == "__main__":
    main()
