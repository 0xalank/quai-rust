"""Summarize primitive costs. The 32-byte key is the only Qi overhead counted."""
import csv
import hashlib
import json
import math
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median
from types import SimpleNamespace

from compact_check import ways
from model import costs

Q20 = "73d02fc95d28c1bad72d531e48f62692a7768886ca614507116b67c20d037762"
Q24 = "fb05eec071f78fc7a1863769ff7393432c26b379272f3fce5600e9c375240465"


def quantile(samples, q):
    return sorted(samples)[math.ceil(len(samples)*q)-1]


def main(folder, tables):
    data = defaultdict(lambda: defaultdict(list))
    params = {}
    for line in csv.DictReader((folder/"compact.csv").open()):
        name, op = line["profile"], line["operation"]
        runs = data[name][op]
        assert int(line["iteration"]) == len(runs)
        dims = int(line["signature_bytes"]), int(line["cache_bytes"])
        assert params.setdefault(name, dims) == dims
        runs.append(int(line["ns"])/1000)
    qtables = {}
    if tables:
        for q, expected, path in zip([20, 24], [Q20, Q24], tables, strict=True):
            assert hashlib.sha256(path.read_bytes()).hexdigest() == expected
            qtables[q] = path.read_text().splitlines()
    settings = {}
    counters = defaultdict(list)
    for line in (folder/"compact.jsonl").open():
        p = SimpleNamespace(**json.loads(line))
        signature = bytes.fromhex(p.sig)
        count = p.b+p.u+p.r*(p.l+1)
        assert len(signature) == params[p.name][0] == 20+16*(count+p.chains+p.h)
        assert len(bytes.fromhex(p.pk)) == 32
        counters[p.name].append(int.from_bytes(signature[16:20], "big")+1)
        if p.name not in settings:
            assert ways(p.chains,p.w-1,p.sum-1) < 2**128 <= ways(p.chains,p.w-1,p.sum)
            if qtables:
                row = qtables[p.log_q][p.row-1].split(",")
                assert row[:-1] == list(map(str,[p.h,p.k,p.l,p.r,p.b,p.u,
                                                 " ".join(map(str,p.c)),p.e,p.delta]))
            # Compute the published bottom count by subtracting a standard
            # wrapper. Replace it with the exact constant-sum wrapper.
            baseline = SimpleNamespace(**{**vars(p), "w": 16})
            _, _, checks, _, regen, expected = costs(baseline)
            checks += p.sum-280
            settings[p.name] = (p.log_q, p.row, p.chains, p.sum, checks, regen, expected)
    assert set(data) == {"tree18", "compact18", "compact18-v", "compact19", "compact19-q24"}
    with (folder/"summary.csv").open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["profile","sig_B","with_pk_B","cache_B","setup_ms","sign_n","sign_p50_ms",
                    "sign_p95_ms","verify_n","verify_p50_us","verify_p95_us","verify_p99_us",
                    "verify_max_us","verify_under_50_count","log2_quota","row","chains","chain_sum",
                    "model_verify_calls","model_regeneration","model_expected_trials","median_trials"])
        for name, ops in data.items():
            setup, = ops["keygen"]
            s,v = ops["sign"],ops["verify"]
            size,cache=params[name]
            assert len(v)==1000 and len(s)==(11 if name=="compact19-q24" else 31)
            if name!="tree18":
                assert len(counters[name]) == len(s)
            w.writerow([name,size,size+32,cache,setup/1000,len(s),median(s)/1000,
                        quantile(s,.95)/1000 if len(s)>=20 else "",len(v),median(v),
                        quantile(v,.95),quantile(v,.99),max(v),sum(x<50 for x in v),
                        *settings.get(name,(24,16666,35,"",661,1244671,126185.23)),
                        median(counters[name]) if counters[name] else ""])


if __name__ == "__main__":
    main(Path(sys.argv[1]),list(map(Path,sys.argv[2:])))
