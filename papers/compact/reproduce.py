"""Recompute the paper from the offline distribution or the original checkout."""
import argparse
import csv
import hashlib
import json
import math
import os
from fractions import Fraction as F
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile
from types import SimpleNamespace

if not __debug__:
    raise SystemExit("Run Python without -O so all checks execute.")
root = Path(__file__).resolve().parent
archive = (root/"lab").is_dir()
lab = root/"lab" if archive else root.parents[1]/"research/bgs-cc"
results = root.parents[1]/"results" if not archive else root/"data"
A = results/("A" if archive else "bgs-compact-20261217")
B = results/("B" if archive else "bgs-compact-paper-repeat-20261217")
sys.path.insert(0, str(lab))
import compact_check
import coverage_bound
import compact_summary
from check import count
from proof import toy, sensitivity


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_manifest():
    sums = root/"SHA256SUMS"
    if archive:
        entries = sums.read_text().splitlines()
        for entry in entries:
            hexdigest, path = entry.split("  ", 1)
            assert digest(root/path) == hexdigest, path
        print("Verified", len(entries), "archive checksums")
    for folder in [A, B]:
        mf = "original-input.sha256" if folder == A and not archive else "input.sha256"
        for line in (folder/mf).read_text().splitlines():
            value, name = line.split("  ", 1)
            if name == "target/release/compact":
                assert value == "7df01a2e434b77ef461d85cdb0e77dd44aa7fba1538d4dfb4d5c233a659fee10"
                continue  # Observed binary digest only. Binaries are not distributed.
            path = A/"timed-compact.rs" if name == "src/bin/compact.rs" and folder == A else lab/name
            assert digest(path) == value, name
        for line in (folder/"output.sha256").read_text().splitlines():
            value, name = line.split("  ", 1)
            path = lab/name if name == "compact_summary.py" else folder/Path(name).name
            assert digest(path) == value, name
    original = (A/"timed-compact.rs").read_bytes()
    assert (lab/"src/bin/compact.rs").read_bytes() == (
        original+b'\n#[cfg(test)]\n#[path = "../compact_ledger.rs"]\nmod ledger;\n')


def measurements(folder, label, tables):
    print("\n", label, "profile, setup s, signing median ms, verification median/p95/p99/max us, count >=50 us")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for f in ("compact.jsonl", "compact.csv"):
            (tmp/f).write_bytes((folder/f).read_bytes())
        compact_summary.main(tmp, tables)
        assert (tmp/"summary.csv").read_bytes() == (folder/"summary.csv").read_bytes()
    with (folder/"compact.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 5140
    misses = 0
    for name in dict.fromkeys(row["profile"] for row in rows):
        def samples(op):
            return [int(x["ns"]) for x in rows if x["profile"] == name and x["operation"] == op]
        setup, = samples("keygen")
        signing = samples("sign")
        v = sorted(samples("verify"))
        slow = sum(t >= 50000 for t in v)
        if name != "tree18":
            misses += slow
        print(label, name, setup/1e9, median(signing)/1e6, median(v)/1e3,
              v[949]/1e3, v[989]/1e3, v[-1]/1e3, slow)
    print("Compact >=50 us", misses, "/ 4000")
    compact_check.main(folder/"compact.jsonl")
    assert (folder/"compact.jsonl").read_bytes() == (A/"compact.jsonl").read_bytes()


def profiles():
    for line in (A/"compact.jsonl").read_text().splitlines():
        yield SimpleNamespace(**json.loads(line))


def coverage(extended):
    expected = (results if archive else A)/"coverage.jsonl"
    bounds = {v["profile"]:v for v in map(json.loads, expected.read_text().splitlines())}
    control = (results if archive else B)/"tree18.jsonl"
    report = subprocess.check_output([sys.executable, "-B", str(lab/"check.py"), str(control)], text=True)
    assert report.splitlines()[-1] == "verified 31 vectors, rejected 403 mutations"
    print("Control", report.splitlines()[-1])
    p0 = SimpleNamespace(**json.loads(control.read_text().splitlines()[0]))
    p0.log_q = 24
    suites = {"tree18":p0, **{p.name:p for p in profiles()}}
    assert set(suites) == set(bounds) and len(bounds) == 5
    print("\nProfile, N, width, outer capacity, V, 1/tau, -log2(rho upper), relative width")
    for name, p in suites.items():
        n = count(tuple(p.c), p.e)
        z = 2**(p.b+p.u)*(2**p.l*n)**p.r
        width = (z-1).bit_length()
        tau = F(p.delta*z, 2**(32+width))
        blocks = (32+p.h+width+127)//128
        if name == "tree18":
            v = 1+blocks+p.b+p.u+p.r*(p.e+sum(p.c[:-1])+p.l+1)+35*15+1+p.h
            assert v == 906
            cap = "checksum"
        else:
            v = 1+blocks+p.b+p.u+p.r*(p.e+sum(p.c[:-1])+p.l+1)+p.sum+1+p.h
            cap = compact_check.ways(p.chains, p.w-1, p.sum)
            assert cap >= 2**128 and blocks == 2 and v <= 1034
            # Check every proper suffix table entry against an arbitrary-precision recurrence.
            row = [1]+[0]*p.sum
            for _ in range(1, p.chains):
                total, nxt = 0, []
                for s, num in enumerate(row):
                    total += num - (row[s-p.w] if s >= p.w else 0)
                    nxt.append(total)
                assert max(nxt) < 2**128
                row = nxt
            assert sum(row[p.sum-p.w+1:]) == cap
        lo, hi = coverage_bound.interval(p)
        saved = bounds[name]
        assert (lo, hi, 320, p.log_q) == (saved["rho_lower_num"], saved["rho_upper_num"],
                                         saved["denominator_power"], saved["log_q"])
        assert 0 < lo <= hi < 2**192
        print(name, n, width, cap, v, round(float(1/tau), 2),
              round(-math.log2(hi/2**320), 6), (hi-lo)/lo)
    toy.run(coverage_bound.local_terms)
    if extended:
        comparisons = sensitivity.run(suites.values())
        saved = (results if archive else B)/"sensitivity.jsonl"
        assert comparisons == list(map(json.loads, saved.read_text().splitlines()))
        for row in comparisons:
            assert round(-math.log2(row["upper"]/2**384), 2) == round(-math.log2(row["lower"]/2**384), 2)
            main = bounds[row["profile"]]
            if row["signatures"] == 2**main["log_q"]:
                assert (main["rho_lower_num"] << 64) <= row["upper"]
                assert (main["rho_upper_num"] << 64) >= row["lower"]


def certificate(users, exponent):
    # Uniform upper bound for independent public seeds, all users in one suite.
    s = 2**24
    T = 2**exponent+1034
    seed = F(math.comb(users, 2), 2**128)
    x2 = F(4*T*T, 2**128)
    y2 = F(users*math.comb(s, 2), 2**256) + 4*T*T*(F(1+users, 2**128)+F(s, 2**256))
    # Find largest b with seed + (sqrt(x2)+sqrt(y2))^2 <= 2^-b, exactly.
    best = 0
    for b in range(1, 129):
        slack = F(1, 2**b)-seed-x2-y2
        if slack < 0 or slack*slack < 4*x2*y2:
            break
        best = b
    return best


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", type=Path, help="Run the locked Rust benchmark into a NEW directory.")
    parser.add_argument("--sensitivity", action="store_true", help="Recompute all 20 signing limits.")
    parser.add_argument("--lean", action="store_true")
    parser.add_argument("--tables", type=Path, nargs=2, metavar=("Q20", "Q24"))
    args = parser.parse_args()
    tables = args.tables or []
    check_manifest()
    measurements(A, "A", tables)
    measurements(B, "B", tables)
    coverage(args.sensitivity)
    print("Quantum query exponents 32, 40, 48, 56, 60. Zero means vacuous.")
    for users in (1, 2**20):
        print(users, [certificate(users, q) for q in (32, 40, 48, 56, 60)])
    if args.lean:
        subprocess.run(["lean", "proof/Compact.lean"], check=True, cwd=root)
    if args.bench:
        path = args.bench.resolve()
        path.mkdir(parents=True, exist_ok=False)
        subprocess.run(["sh", "compact.sh", str(path)], cwd=lab, check=True,
                       env=dict(os.environ, CARGO_NET_OFFLINE="true"))
        measurements(path, "fresh", tables)
    print("All requested checks passed.")


if __name__ == "__main__":
    main()
