import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401

from relayd.metrics import UsageTracker
from relayd.service import Service


class UsageTrackerTests(unittest.TestCase):
    def test_samples_deltas_handles_front_restart_and_filters_by_port(self):
        tracker = UsageTracker()
        t0 = 1_700_000_000.0
        # Initial observation
        tracker.sample(
            {
                4001: {"bytes_in": 1000, "bytes_out": 500, "tunnels": 2, "errors_502": 0},
                4002: {"bytes_in": 2000, "bytes_out": 1000, "tunnels": 1, "errors_502": 1},
            },
            now=t0,
        )
        # Normal increment 10s later
        tracker.sample(
            {
                4001: {"bytes_in": 4000, "bytes_out": 1500, "tunnels": 3, "errors_502": 0},
                4002: {"bytes_in": 2500, "bytes_out": 1200, "tunnels": 1, "errors_502": 1},
            },
            now=t0 + 10.0,
        )
        # Simulated relayd-front restart (counters drop below previous raw values)
        tracker.sample(
            {
                4001: {"bytes_in": 500, "bytes_out": 200, "tunnels": 1, "errors_502": 0},
                4002: {"bytes_in": 100, "bytes_out": 50, "tunnels": 0, "errors_502": 0},
            },
            now=t0 + 20.0,
        )

        slot_meta = {
            4001: {"node": "ss-amsterdam", "tier": "ss"},
            4002: {"node": "ss-ashburn", "tier": "ss"},
        }
        overall = tracker.snapshot(window="15m", slot_meta=slot_meta, now=t0 + 20.0)
        self.assertEqual(overall["window"], "15m")
        self.assertEqual(overall["capacity"], 90)
        self.assertEqual(len(overall["series"]["down_bps"]), 90)
        self.assertEqual(overall["totals"]["down"], 4500 + 2600)
        self.assertEqual(overall["totals"]["up"], 1700 + 1250)
        self.assertEqual(overall["totals"]["errors_502"], 1)

        one = tracker.snapshot(window="15m", port=4001, slot_meta=slot_meta, now=t0 + 20.0)
        self.assertEqual(one["scope_port"], 4001)
        self.assertEqual(one["totals"]["down"], 4500)
        self.assertEqual(one["totals"]["up"], 1700)
        self.assertEqual(one["totals"]["errors_502"], 0)

        subset = tracker.snapshot(window="1h", ports=[4002], slot_meta=slot_meta, now=t0 + 20.0)
        self.assertEqual(subset["window"], "1h")
        self.assertEqual(subset["capacity"], 60)
        self.assertEqual(subset["totals"]["down"], 2600)

    def test_persistence_roundtrip_is_private(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "usage.json"
            t0 = 1_700_000_000.0
            tracker = UsageTracker(path)
            tracker.sample(
                {4001: {"bytes_in": 10_000, "bytes_out": 4_000, "tunnels": 2, "errors_502": 1}},
                now=t0,
            )
            tracker.save()
            self.assertTrue(path.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

            reloaded = UsageTracker(path).load(now=t0 + 30.0)
            snap = reloaded.snapshot(window="24h", now=t0 + 30.0)
            self.assertEqual(snap["totals"]["down"], 10_000)
            self.assertEqual(snap["totals"]["up"], 4_000)
            self.assertEqual(snap["totals"]["errors_502"], 1)


class LiveProbeTaggingTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_marks_internal_probe_hosts(self):
        with TemporaryDirectory() as folder:
            service = Service(folder, front_binary="python")
            service.registry.load()
            service.state = service.store.load()
            service.settings = service.state.settings

            class FakeEngine:
                running = True

                async def connections(self):
                    return {
                        "downloadTotal": 1000,
                        "uploadTotal": 500,
                        "connections": [
                            {
                                "rule": "inbound=s0",
                                "chains": ["n_a"],
                                "metadata": {
                                    "host": "keycashv2.pro",
                                    "destinationIP": "1.2.3.4",
                                    "destinationPort": "443",
                                },
                                "upload": 300,
                                "download": 900,
                            },
                            {
                                "rule": "inbound=s1",
                                "chains": ["n_b"],
                                "metadata": {
                                    "host": "www.gstatic.com",
                                    "destinationIP": "142.250.0.1",
                                    "destinationPort": "80",
                                },
                                "upload": 200,
                                "download": 0,
                            },
                        ],
                    }

            service.engine = FakeEngine()
            res = await service.live()
            by_host = {row["host"]: row for row in res["connections"]}
            self.assertFalse(by_host["keycashv2.pro"]["is_probe"])
            self.assertTrue(by_host["www.gstatic.com"]["is_probe"])


if __name__ == "__main__":
    unittest.main()
