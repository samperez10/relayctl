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


if __name__ == "__main__":
    unittest.main()
