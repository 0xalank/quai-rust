import json
import unittest
from unittest.mock import patch

import check_stratum_shares as monitor


def stats(uptime, valid=0, stale=0, invalid=0):
    def row(v, s, i):
        return dict(validShares=v, staleShares=s, invalidShares=i,
                    worksharesFound=0, blocksFound=0,
                    rejectionReasons={"unknownJob": s, "lowDifficulty": i, "private": 10})
    pool = row(valid, stale, invalid)
    pool.update(uptime=uptime, poolName="private", algorithms={
        "sha256": row(valid, stale, invalid), "scrypt": row(0, 0, 0),
        "kawpow": row(0, 0, 0), "private": row(0, 0, 0),
    })
    return pool


class Reports(unittest.TestCase):
    def test_interval_and_privacy(self):
        def info(n):
            work = {a: {"templateAvailable": a == "sha256"} for a in monitor.ALGOS}
            work.update(withinHeadWindow=True, workshareGossip={"queued": n, "failed": 2})
            return dict(mode="compact", poolName="private", blockHeight=10, peerCount=2,
                        sync={"peerHead": 11, "address": "private"}, work=work)

        values = [stats(1, 10, 3, 2), info(5), stats(61, 17, 4, 4), info(8)]
        with patch.object(monitor, "get", side_effect=values):
            data = monitor.report(monitor.sample(3336), monitor.sample(3336), 60)
        self.assertNotIn("private", json.dumps(data))
        self.assertEqual(data["pool"], data["algorithms"]["sha256"])
        self.assertEqual(data["pool"]["submitted"], 10)
        self.assertEqual(data["pool"]["stalePct"], 10)
        self.assertEqual(data["pool"]["invalidPct"], 20)
        self.assertEqual(data["pool"]["rejectionReasons"], {"unknownJob": 1, "lowDifficulty": 2})
        self.assertIsNone(data["algorithms"]["kawpow"]["stalePct"])
        self.assertEqual(data["nodeAtEnd"]["headLag"], 1)
        self.assertEqual(data["workshareGossip"], {"queued": 3, "failed": 0})

    def test_restart_or_counter_regression(self):
        for last in [stats(5, 20), stats(41, 20), stats(70, 9), stats(70, True)]:
            with self.assertRaises(ValueError):
                monitor.report((stats(10, 10), None, None), (last, None, None), 60)

    def test_legacy_pool_reports_counts_without_calling_node_info(self):
        snapshots = [stats(1), stats(3, 1, 1)]
        for pool in snapshots:
            for row in [pool, *pool["algorithms"].values()]:
                del row["rejectionReasons"]
        with patch.object(monitor, "get", side_effect=snapshots) as get:
            data = monitor.report(monitor.sample(3336), monitor.sample(3336), 2)
        self.assertEqual(get.call_count, 2)
        self.assertEqual(data["pool"]["stalePct"], 50)
        self.assertIsNone(data["pool"]["rejectionReasons"])
        self.assertIsNone(data["nodeAtEnd"])


if __name__ == "__main__":
    unittest.main()
