"""Independent compact signature verifier using Python bigint combinatorics.

The JSONL contains trusted local test profiles. The SHA-256 addressing and
BGS-CC functions are shared with the original independent Python verifier.
"""
import json
import math
import sys
from functools import cache
from io import BytesIO
from types import SimpleNamespace

from check import bottom, chain, decode, flip, node, path, sha256


@cache
def ways(n, cap, total):
    # Coefficient of x^total in (1 + x + ... + x^cap)^n, by inclusion-exclusion.
    if n == 0:
        return int(total == 0)
    return sum((-1)**i * math.comb(n, i) * math.comb(total-i*(cap+1)+n-1, n-1)
               for i in range(min(n, total//(cap+1))+1))


def decode_sum(rank, n, cap, total):
    if ways(n, cap, total) < 2**128:
        raise ValueError("insufficient constant-sum capacity")
    for left in reversed(range(n)):
        for v in range(min(total, cap)+1):
            size = ways(left, cap, total-v)
            if rank < size:
                total -= v
                yield v
                break
            rank -= size
        else:
            raise ValueError("invalid encoding")
    assert rank == total == 0


def verify(p, pk, msg, sig):
    words = p.b+p.u+p.r*(p.l+1)+p.chains+p.h
    if len(pk)!=32 or len(msg)!=32 or len(sig)!=20+16*words:
        return False
    read = BytesIO(sig).read
    prefix = b"QBG1"+bytes([p.suite])+pk[:16]+bytes(43)
    message = sha256(prefix+b"\x20"+read(16)+pk[16:]+msg).digest()
    parsed = decode(p, prefix, message, read(4))
    if parsed is None:
        return False
    index, routes = parsed
    rank = int.from_bytes(bottom(p, prefix, index, routes, read), "big")
    ends = b"".join(chain(prefix, 10, read(16), p.w-1-d, p.w-1,
                          index=0, pos=index, owner=i)
                    for i, d in enumerate(decode_sum(rank, p.chains, p.w-1, p.sum)))
    leaf = node(prefix, 11, ends, index=0, pos=index)
    root = path(prefix, 12, leaf, index, (read(16) for _ in range(p.h)), index=0)
    return root == pk[16:] and not read(1)


def main(filename):
    count = bad = 0
    for line in open(filename, encoding="utf8"):
        p = SimpleNamespace(**json.loads(line))
        pk, msg, sig = map(bytes.fromhex, (p.pk, p.msg, p.sig))
        if not verify(p, pk, msg, sig):
            raise SystemExit(f"invalid signature for {p.name}")
        count += 1
        start = 20+16*(p.b+p.u+p.r*(p.l+1))
        variants = [(flip(pk,0),msg,sig), (flip(pk,16),msg,sig), (pk,flip(msg,0),sig),
                    (pk,msg,sig[:-1]), (pk,msg,sig+b"\x00")]
        for off in (0,19,20,start-1,start,start+p.chains*16,len(sig)-1):
            variants.append((pk,msg,flip(sig,off)))
        for inputs in variants:
            if verify(p,*inputs):
                raise SystemExit(f"accepted mutation for {p.name}")
            bad += 1
    if not count:
        raise SystemExit("no vectors")
    print(f"verified {count} vectors, rejected {bad} mutations")


if __name__ == "__main__":
    main(sys.argv[1])
