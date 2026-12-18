"""Measure aggregate share outcomes on this machine's built-in Stratum pool."""

import argparse
import http.client
import json
import time


ALGOS = ("sha256", "scrypt", "kawpow")
REASONS = (
    "unknownJob", "outsideHeadWindow", "duplicate", "lowDifficulty",
    "malformed", "invalidProof", "internal", "stale", "invalid",
)
ERRORS = (OSError, http.client.HTTPException, KeyError, TypeError, ValueError, OverflowError)


def get(port, path):
    # Use loopback directly. Never follow redirects, use proxies or echo the
    # raw response. Only the two aggregate endpoints below are needed.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError
        data = json.loads(response.read(128 * 1024))
        if not isinstance(data, dict):
            raise ValueError
        return data
    finally:
        conn.close()


def count(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError
    return value


def flag(value):
    return value if type(value) is bool else None


def delta(first, last, key):
    return count(count(last[key]) - count(first[key]))


def outcomes(first, last):
    valid, stale, invalid = (
        delta(first, last, name + "Shares") for name in ("valid", "stale", "invalid")
    )
    total = valid + stale + invalid
    reasons = None
    if "rejectionReasons" in first and "rejectionReasons" in last:
        before, after = first["rejectionReasons"], last["rejectionReasons"]
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError
        reasons = {}
        for key in REASONS:
            n = count(count(after.get(key, 0)) - count(before.get(key, 0)))
            if n:
                reasons[key] = n
    return {
        "submitted": total, "valid": valid, "stale": stale, "invalid": invalid,
        "worksharesFound": delta(first, last, "worksharesFound"),
        "blocksFound": delta(first, last, "blocksFound"),
        "stalePct": round(100 * stale / total, 3) if total else None,
        "invalidPct": round(100 * invalid / total, 3) if total else None,
        "rejectionReasons": reasons,
    }


def node_status(port):
    info = get(port, "/api/node/info")
    work = info["work"]
    height = count(info["blockHeight"])
    modes = ("compact", "compact-miner", "full", "archive", "stateless", "workshares", "builder-relay")
    sync = info["sync"]
    peer = count(sync["peerHead"]) if isinstance(sync, dict) and "peerHead" in sync else None
    return {
        "mode": info["mode"] if info.get("mode") in modes else None,
        "height": height, "peers": count(info["peerCount"]),
        "headLag": max(0, peer - height) if peer is not None else None,
        "withinHeadWindow": flag(work["withinHeadWindow"]),
        "templateAvailable": {a: flag(work[a]["templateAvailable"]) for a in ALGOS},
    }, {k: count(work["workshareGossip"][k]) for k in ("queued", "failed")}


def sample(port):
    stats = get(port, "/api/pool/stats")
    # Older dashboards can report totals but lack the work diagnostics.
    if "rejectionReasons" in stats:
        try:
            return stats, *node_status(port)
        except ERRORS:
            pass
    return stats, None, None


def report(start, end, seconds):
    first, before, initial = start
    last, after, final = end
    interval = delta(first, last, "uptime")
    if interval < seconds:
        raise ValueError
    gossip = None
    if initial is not None and final is not None:
        gossip = {k: delta(initial, final, k) for k in ("queued", "failed")}
    return {
        "elapsedSeconds": interval,
        "pool": outcomes(first, last),
        "algorithms": {
            a: outcomes(first["algorithms"][a], last["algorithms"][a]) for a in ALGOS
        },
        "nodeAtStart": before, "nodeAtEnd": after, "workshareGossip": gossip,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=3336, help="local dashboard port")
    parser.add_argument("--seconds", type=int, default=60, help="time between samples")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.seconds < 1:
        parser.error("Choose a valid port and a positive number of seconds.")
    try:
        first = sample(args.port)
        time.sleep(args.seconds)
        print(json.dumps(report(first, sample(args.port), args.seconds), indent=2))
    except ERRORS:
        parser.exit(1, "Cannot compare counters. Check the local dashboard port and retry "
                       "without restarting the pool between samples.\n")


if __name__ == "__main__":
    main()
