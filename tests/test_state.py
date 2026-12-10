import json
import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401

from relayd.errors import StateError
from relayd.state import (
    Health,
    Settings,
    Slot,
    State,
    StateStore,
    StatsStore,
)


class SettingsTests(unittest.TestCase):
    def test_defaults_are_usable(self):
        settings = Settings().normalised()
        self.assertEqual(settings.probe_interval, 60)
        self.assertEqual(settings.max_outbounds, 200)
        self.assertTrue(settings.auto_swap)
        self.assertIn("gstatic", settings.probe_url)

    def test_from_dict_ignores_unknown_keys_and_coerces_lists(self):
        settings = Settings.from_dict(
            {
                "probe_interval": "30",
                "global_cap": 99999,
                "allow_from": "35.94.50.168, 10.0.0.1",
                "chain_markers": ["identifier"],
                "mystery": True,
            }
        )
        self.assertEqual(settings.probe_interval, 30)
        self.assertEqual(settings.global_cap, 10000)
        self.assertEqual(settings.allow_from, ("35.94.50.168", "10.0.0.1"))
        self.assertEqual(settings.chain_markers, ("identifier",))

    def test_nonsense_values_fall_back(self):
        settings = Settings.from_dict({"probe_interval": "soon", "timeout": None})
        self.assertEqual(settings.probe_interval, 60)
        self.assertEqual(settings.timeout, 8.0)

    def test_roundtrip(self):
        settings = Settings.from_dict({"public_host": "203.0.113.9", "allow_from": ["1.2.3.4"]})
        again = Settings.from_dict(settings.to_dict())
        self.assertEqual(again.public_host, "203.0.113.9")
        self.assertEqual(again.allow_from, ("1.2.3.4",))
        self.assertEqual(len(again.allow_entries), 1)
        self.assertTrue(again.allow_entries[0].enabled)

    def test_allow_entries_checkbox_pause_and_clear(self):
        settings = Settings.from_dict(
            {
                "allow_entries": [
                    {"ip": "35.94.50.168/32", "enabled": True, "label": "aws-prod"},
                    {"ip": "198.51.100.5/24", "enabled": False, "label": "office"},
                ]
            }
        )
        self.assertEqual(settings.allow_from, ("35.94.50.168",))
        enforced, active = settings.allowlist_spec()
        self.assertTrue(enforced)
        self.assertEqual(active, ("35.94.50.168",))
        self.assertEqual(settings.allow_entries[1].ip, "198.51.100.0/24")

        # All entries unchecked -> still enforced with empty active list (blocks external).
        paused = Settings.from_dict(
            {"allow_entries": [{"ip": "35.94.50.168", "enabled": False, "label": "aws"}]}
        )
        self.assertEqual(paused.allowlist_spec(), (True, ()))

        # Clearing allow_entries to [] clears allow_from -> open (not enforced).
        cleared = Settings.from_dict({"allow_from": ["35.94.50.168"], "allow_entries": []})
        self.assertEqual(cleared.allowlist_spec(), (False, ()))


class StateStoreTests(unittest.TestCase):
    def test_missing_file_yields_defaults(self):
        with TemporaryDirectory() as folder:
            state = StateStore(Path(folder) / "state.json").load()
            self.assertEqual(state.slots, [])
            self.assertEqual(state.settings.probe_interval, 60)

    def test_roundtrip_is_private(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "state.json"
            store = StateStore(path)
            state = store.load()
            state.settings.public_host = "159.223.150.182"
            state.slots.append(Slot(port=4013, socks_port=4101, node_id="vl-a"))
            store.save(state)

            again = store.load()
            self.assertEqual(again.settings.public_host, "159.223.150.182")
            self.assertEqual(again.slots[0].node_id, "vl-a")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_duplicate_port_is_rejected_on_load(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "state.json"
            payload = {
                "slots": [
                    {"port": 4013, "socks_port": 4101, "node_id": "a"},
                    {"port": 4013, "socks_port": 4102, "node_id": "b"},
                ]
            }
            path.write_text(json.dumps(payload))
            with self.assertRaises(StateError) as caught:
                StateStore(path).load()
            self.assertIn("twice", str(caught.exception))

    def test_corrupt_file_is_reported(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "state.json"
            path.write_text("[1, 2, 3]")
            with self.assertRaises(StateError):
                StateStore(path).load()

    def test_lock_is_reentrant_across_regions(self):
        with TemporaryDirectory() as folder:
            store = StateStore(Path(folder) / "state.json")
            with store.locked():
                with store.locked():
                    pass
            self.assertTrue((Path(folder) / ".state.lock").exists())


class StatsTests(unittest.TestCase):
    def test_success_clears_failure_state(self):
        with TemporaryDirectory() as folder:
            stats = StatsStore(Path(folder) / "stats.json").load()
            stats.failure("abc", error="timeout", threshold=2, cooldown=600, now=1000)
            stats.failure("abc", error="timeout", threshold=2, cooldown=600, now=1001)
            self.assertTrue(stats.health("abc").quarantined(1002))
            stats.success("abc", latency_ms=1800, exit_ip="1.2.3.4", now=1010)
            health = stats.health("abc")
            self.assertEqual(health.failures, 0)
            self.assertFalse(health.quarantined(1011))
            self.assertEqual(health.exit_ip, "1.2.3.4")
            self.assertTrue(health.fresh(60, now=1020))
            self.assertFalse(health.fresh(60, now=1200))

    def test_saves_and_reloads(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "stats.json"
            stats = StatsStore(path).load()
            stats.success("abc", latency_ms=1500.0, exit_ip="9.9.9.9")
            stats.set("abc", chain_ok=True, chain_ms=1600.0)
            stats.save()

            again = StatsStore(path).load()
            health = again.health("abc")
            self.assertEqual(health.latency_ms, 1500.0)
            self.assertTrue(health.chain_ok)
            self.assertEqual(health.exit_ip, "9.9.9.9")

    def test_prune_drops_unknown_fingerprints(self):
        with TemporaryDirectory() as folder:
            stats = StatsStore(Path(folder) / "stats.json").load()
            stats.success("keep", latency_ms=1)
            stats.success("drop", latency_ms=1)
            self.assertEqual(stats.prune({"keep"}), 1)
            self.assertNotIn("drop", stats._health)


class StateModelTests(unittest.TestCase):
    def test_find_matches_bind_address(self):
        state = State()
        state.slots.append(Slot(port=4013, socks_port=4101, node_id="a", bind_ip="127.0.0.1"))
        self.assertIsNotNone(state.find(4013))
        self.assertIsNotNone(state.find(4013, "127.0.0.1"))
        self.assertIsNone(state.find(4013, "10.0.0.1"))

    def test_health_thresholds(self):
        health = Health(latency_ms=2000)
        self.assertFalse(health.quarantined(10))
        health.quarantined_until = 50
        self.assertTrue(health.quarantined(40))
        self.assertFalse(health.quarantined(60))


if __name__ == "__main__":
    unittest.main()
