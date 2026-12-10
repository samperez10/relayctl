import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401

from relayd.errors import EngineError
from relayd.service import Service


class FakeEngine:
    """Just enough of SingboxEngine for the supervisor to reason about."""

    def __init__(self, running=True):
        self._running = running
        self.pid = 4242 if running else None
        self.config_path = Path("/tmp/relayd-test-engine.json")

    @property
    def running(self):
        return self._running


class GuardTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.service = Service(self.folder.name)
        self.calls = 0
        self.failure = None

    async def apply(self, **kwargs):
        self.calls += 1
        if self.failure is not None:
            raise self.failure
        self.service.engine._running = True

    def install(self, running):
        self.service.engine = FakeEngine(running)
        self.service._apply_engine = self.apply
        # A real daemon with slots has rendered at least one outbound.
        self.service._engine_ids = {"vl-a"}

    async def test_dead_engine_is_restarted(self):
        self.install(running=False)
        self.assertTrue(await self.service._engine_guard())
        self.assertEqual(self.calls, 1)
        self.assertTrue(self.service.engine.running)
        self.assertFalse(self.service._restarting)

    async def test_live_engine_is_left_alone(self):
        self.install(running=True)
        self.assertFalse(await self.service._engine_guard())
        self.assertEqual(self.calls, 0)

    async def test_empty_inventory_is_not_treated_as_a_dead_engine(self):
        self.install(running=False)
        self.service._engine_ids = set()
        self.assertFalse(await self.service._engine_guard())
        self.assertEqual(self.calls, 0)

    async def test_no_engine_is_a_noop(self):
        self.service.engine = None
        self.assertFalse(await self.service._engine_guard())
        self.assertEqual(self.calls, 0)

    async def test_concurrent_calls_do_not_double_restart(self):
        self.install(running=False)
        self.service._restarting = True
        self.assertFalse(await self.service._engine_guard())
        self.assertEqual(self.calls, 0)

    async def test_failed_restart_propagates_and_clears_the_flag(self):
        self.install(running=False)
        self.failure = EngineError("sing-box exited during startup")
        with self.assertRaises(EngineError):
            await self.service._engine_guard()
        self.assertEqual(self.calls, 1)
        self.assertFalse(self.service._restarting)

        # The next attempt is allowed, and succeeds once the cause is gone.
        self.failure = None
        self.assertTrue(await self.service._engine_guard())
        self.assertEqual(self.calls, 2)

    async def test_engine_restart_reapplies_the_config(self):
        self.install(running=True)
        self.calls = 0
        result = await self.service.engine_restart()
        self.assertEqual(self.calls, 1)
        self.assertTrue(result["running"])

    async def test_probe_round_repairs_the_engine_first(self):
        self.install(running=False)

        class EmptyTable:
            @staticmethod
            def slots():
                return []

        self.service.table = EmptyTable()
        await self.service._round()
        self.assertEqual(self.calls, 1)
        self.assertTrue(self.service.engine.running)

    async def test_status_exposes_top_level_username_and_rejected(self):
        self.install(running=True)
        self.service.credentials.set_username("alice")
        data = self.service.status()
        self.assertEqual(data["username"], "alice")
        self.assertEqual(data["rejected"], 0)
        self.assertEqual(data["front"]["username"], "alice")

    async def test_reload_reapplies_engine(self):
        self.install(running=True)
        self.calls = 0
        result = await self.service.reload()
        self.assertEqual(self.calls, 1)
        self.assertTrue(result["running"])

    async def test_node_prune_drops_disabled_unused_nodes_only(self):
        import support as sup

        self.install(running=True)
        n1, _ = self.service.registry.add_uri(sup.reality_uri("1.1.1.1"), tier="premium")
        n2, _ = self.service.registry.add_uri(sup.reality_uri("2.2.2.2"), tier="premium")
        self.service.registry.set_enabled(n1.id, False)
        self.service.registry.set_enabled(n2.id, False)
        from relayd.state import Slot

        # Pretend n1 is still assigned to a slot; prune must spare it.
        self.service.state.slots.append(Slot(port=4013, socks_port=4101, node_id=n1.id))
        result = await self.service.node_prune(disabled_only=True)
        self.assertEqual(result["removed"], [n2.id])
        self.assertTrue(self.service.registry.assigned(n1.id))
        self.assertFalse(self.service.registry.assigned(n2.id))


class FailoverHardeningTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.service = Service(self.folder.name, front_binary="python")
        self.service.registry.load()
        self.service.state = self.service.store.load()
        self.service.settings = self.service.state.settings
        self.service.stats.load()
        self.service.credentials.load()
        from relayd.slots import SlotTable

        self.service.table = SlotTable(
            self.service.state,
            self.service.registry,
            self.service.stats,
            self.service.settings,
        )
        self.engine = FakeEngine(running=True)
        self.engine.last_render = type(
            "Render",
            (),
            {"selectors": {4101: "sel0", 4102: "sel1", 4103: "sel2", 4200: "sel99"}},
        )()
        self.swapped_selectors = []

        async def fake_set_selector(selector, tag):
            self.swapped_selectors.append((selector, tag))

        self.engine.set_selector = fake_set_selector
        self.service.engine = self.engine

    async def test_verify_before_promote_skips_dead_standby(self):
        n_active, _ = self.service.registry.add_uri(support.reality_uri("1.1.1.1"), tier="premium")
        n_dead, _ = self.service.registry.add_uri(support.reality_uri("2.2.2.2"), tier="premium")
        n_live, _ = self.service.registry.add_uri(support.reality_uri("3.3.3.3"), tier="premium")
        self.service._engine_ids = {n_active.id, n_dead.id, n_live.id}
        slot = self.service.table.add(4013, n_active.id)

        # Make active quarantined, dead standby higher-scored than live standby.
        self.service.stats.failure(n_active.fingerprint, error="down", threshold=1, cooldown=600)
        self.service.stats.success(n_dead.fingerprint, latency_ms=20)
        self.service.stats.success(n_live.fingerprint, latency_ms=80)

        checked = []

        async def fake_verify(candidate):
            checked.append(candidate.id)
            return candidate.id == n_live.id

        self.service._verify_candidate = fake_verify
        swap = await self.service._promote(slot)
        self.assertIsNotNone(swap)
        self.assertEqual(swap.new_id, n_live.id)
        self.assertEqual(checked, [n_dead.id, n_live.id])
        self.assertEqual(slot.node_id, n_live.id)

    async def test_flap_damping_caps_swaps_per_hour(self):
        import time as _time

        n1, _ = self.service.registry.add_uri(support.reality_uri("1.1.1.1"), tier="premium")
        n2, _ = self.service.registry.add_uri(support.reality_uri("2.2.2.2"), tier="premium")
        self.service._engine_ids = {n1.id, n2.id}
        slot = self.service.table.add(4013, n1.id)
        self.service.settings.max_swaps_per_hour = 2
        now = _time.time()
        self.service._swaps = [
            {"at": now - 10, "port": 4013, "old": "a", "new": "b"},
            {"at": now - 5, "port": 4013, "old": "b", "new": "c"},
        ]
        self.assertTrue(self.service._flap_damped(4013, now=now))
        self.assertIsNone(await self.service._promote(slot))

    async def test_global_outage_canary_suppresses_quarantine(self):
        from unittest.mock import patch

        nodes = [
            self.service.registry.add_uri(support.reality_uri(f"1.1.1.{i}"), tier="premium")[0]
            for i in range(1, 5)
        ]
        self.service._engine_ids = {n.id for n in nodes}
        for idx, node in enumerate(nodes[:3]):
            self.service.table.add(4013 + idx, node.id)

        async def always_fail(*args, **kwargs):
            raise OSError("network unreachable")

        async def canary_down():
            return False

        self.service._direct_canary = canary_down
        with patch("relayd.service.liveness", side_effect=always_fail):
            await self.service._round()

        # None of the nodes should have been poisoned or quarantined.
        for node in nodes[:3]:
            health = self.service.stats.health(node.fingerprint)
            self.assertEqual(health.failures, 0)
            self.assertFalse(health.quarantined())

    async def test_seed_credentials_preserves_rotated_secrets_on_restart(self):
        n1, _ = self.service.registry.add_uri(support.reality_uri("1.1.1.1"), tier="premium")
        n2, _ = self.service.registry.add_uri(support.reality_uri("2.2.2.2"), tier="premium")
        self.service.table.add(4013, n1.id)
        self.service.table.add(4014, n2.id)
        self.service.credentials.set_password(4013, "rotated-secret", grace=0)
        self.service._password = "shared-password"
        self.service._seed_credentials()
        # Existing rotated port keeps its secret; only unconfigured 4014 gets shared.
        self.assertEqual(self.service.credentials.password(4013), "rotated-secret")
        self.assertEqual(self.service.credentials.password(4014), "shared-password")


if __name__ == "__main__":
    unittest.main()
