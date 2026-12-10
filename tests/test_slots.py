import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401

from relayd.errors import PortConflict, SlotError, StateError, UnknownNode
from relayd.slots import PUBLIC_HIGH, PUBLIC_LOW, SlotTable
from relayd.state import Settings, Slot, State, StatsStore


class TableTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.registry = support.registry(
            self.folder.name,
            support.reality_uri("1.1.1.1"),
            support.reality_uri("2.2.2.2"),
            support.reality_uri("9.9.9.9"),
            support.ss_uri(),
            tiers={0: "premium", 1: "premium", 2: "premium", 3: "ss"},
        )
        self.stats = StatsStore(Path(self.folder.name) / "stats.json").load()
        self.state = State(settings=Settings().normalised())
        self.table = SlotTable(self.state, self.registry, self.stats)
        self.premium = [node for node in self.registry.nodes() if node.tier == "premium"]
        self.ss = [node for node in self.registry.nodes() if node.tier == "ss"][0]

    def test_add_allocates_engine_ports_in_order(self):
        first = self.table.add(4013, self.premium[0].id)
        second = self.table.add(4014, self.premium[1].id)
        self.assertEqual((first.socks_port, second.socks_port), (4101, 4102))
        self.assertEqual(len(self.state.slots), 2)

    def test_public_port_block_is_enforced(self):
        for port in (4000, 1024, PUBLIC_HIGH + 1):
            with self.assertRaises(SlotError):
                self.table.add(port, self.premium[0].id)
        self.assertEqual(self.state.slots, [])

    def test_duplicate_port_conflicts(self):
        self.table.add(4013, self.premium[0].id)
        with self.assertRaises(PortConflict):
            self.table.add(4013, self.premium[1].id)

    def test_disabled_node_cannot_be_assigned(self):
        node = self.premium[0]
        self.registry.set_enabled(node.id, False)
        with self.assertRaises(SlotError) as caught:
            self.table.add(4013, node.id)
        self.assertIn("disabled", str(caught.exception))

    def test_unknown_node(self):
        with self.assertRaises(UnknownNode):
            self.table.add(4013, "vl-nope")

    def test_remove_frees_the_port_and_engine_port(self):
        slot = self.table.add(4013, self.premium[0].id)
        removed = self.table.remove(4013)
        self.assertEqual(removed.port, slot.port)
        self.assertEqual(self.table.allocate_socks(), 4101)

    def test_cross_tier_swap_needs_force(self):
        self.table.add(4013, self.premium[0].id)
        with self.assertRaises(SlotError) as caught:
            self.table.swap(4013, self.ss.id)
        self.assertIn("force", str(caught.exception))
        swap = self.table.swap(4013, self.ss.id, force=True)
        self.assertEqual(swap.old_id, self.premium[0].id)
        self.assertEqual(swap.new_id, self.ss.id)

    def test_pin_toggles_and_is_kept(self):
        slot = self.table.add(4013, self.premium[0].id)
        self.assertFalse(slot.pinned)
        self.assertTrue(self.table.pin(4013).pinned)
        self.assertTrue(self.state.find(4013).pinned)
        self.assertFalse(self.table.pin(4013, pinned=False).pinned)
        with self.assertRaises(SlotError):
            self.table.pin(4099)

    def test_pinned_does_not_block_a_manual_swap(self):
        self.table.add(4013, self.premium[0].id, pinned=True)
        swap = self.table.swap(4013, self.premium[1].id)
        self.assertEqual(swap.new_id, self.premium[1].id)

    def test_swap_to_the_same_node_is_a_noop(self):
        self.table.add(4013, self.premium[0].id)
        swap = self.table.swap(4013, self.premium[0].id)
        self.assertEqual(swap.old_id, swap.new_id)

    def test_rank_orders_by_measured_latency(self):
        for node, latency in (
            (self.premium[0], 3000.0),
            (self.premium[1], 1500.0),
            (self.premium[2], 2000.0),
        ):
            self.stats.success(node.fingerprint, latency_ms=latency)
        ranked = [node.id for node in self.table.rank(tier="premium")]
        self.assertEqual(
            ranked, [self.premium[1].id, self.premium[2].id, self.premium[0].id]
        )

    def test_rank_excludes_quarantined_and_disabled(self):
        for node in self.premium:
            self.stats.success(node.fingerprint, latency_ms=2000.0)
        self.stats.failure(
            self.premium[0].fingerprint, error="timeout", threshold=1, cooldown=600
        )
        self.registry.set_enabled(self.premium[1].id, False)
        ranked = [node.id for node in self.table.rank(tier="premium")]
        self.assertEqual(ranked, [self.premium[2].id])

    def test_shared_network_scores_lower(self):
        neighbour = support.make_node(support.reality_uri("1.1.2.3"), existing=self.registry.ids())
        self.stats.success(self.premium[0].fingerprint, latency_ms=2000.0)
        self.stats.success(neighbour.fingerprint, latency_ms=2000.0)
        self.stats.success(self.premium[2].fingerprint, latency_ms=2000.0)
        self.table.add(4013, self.premium[0].id)
        self.assertGreater(
            self.table.score(self.premium[2]), self.table.score(neighbour)
        )

    def test_promote_prefers_a_better_node_of_the_same_tier(self):
        slot = self.table.add(4013, self.premium[0].id)
        self.stats.success(self.premium[0].fingerprint, latency_ms=4000.0)
        self.stats.success(self.premium[1].fingerprint, latency_ms=1200.0)
        self.stats.success(self.premium[2].fingerprint, latency_ms=1500.0)
        swap = self.table.promote(slot)
        self.assertIsNotNone(swap)
        self.assertEqual(swap.new_id, self.premium[1].id)

    def test_promote_declines_when_the_slot_already_has_the_best(self):
        slot = self.table.add(4013, self.premium[0].id)
        self.stats.success(self.premium[0].fingerprint, latency_ms=1000.0)
        self.stats.success(self.premium[1].fingerprint, latency_ms=5000.0)
        self.stats.success(self.premium[2].fingerprint, latency_ms=6000.0)
        self.assertIsNone(self.table.promote(slot))

    def test_promote_never_crosses_tiers(self):
        slot = self.table.add(4013, self.premium[0].id)
        self.stats.success(self.premium[0].fingerprint, latency_ms=9000.0)
        self.stats.success(self.ss.fingerprint, latency_ms=800.0)
        self.assertIsNone(self.table.promote(slot))

    def test_validate_catches_a_dangling_node(self):
        self.state.slots.append(Slot(port=4013, socks_port=4101, node_id="vl-missing"))
        with self.assertRaises(StateError) as caught:
            self.table.validate()
        self.assertIn("nodes.json", str(caught.exception))

    def test_validate_catches_shared_engine_ports(self):
        self.state.slots.append(Slot(port=4013, socks_port=4101, node_id=self.premium[0].id))
        self.state.slots.append(Slot(port=4014, socks_port=4101, node_id=self.premium[1].id))
        with self.assertRaises(StateError):
            self.table.validate()

    def test_validate_catches_public_port_outside_the_block(self):
        self.state.slots.append(Slot(port=22, socks_port=4101, node_id=self.premium[0].id))
        with self.assertRaises(StateError):
            self.table.validate()

    def test_free_public_skips_used_ports(self):
        self.table.add(4013, self.premium[0].id)
        self.table.add(4014, self.premium[1].id)
        self.assertEqual(self.table.free_public(), 4001)
        self.assertEqual(self.table.free_public(base=4013), 4015)
        self.assertEqual(PUBLIC_LOW, 4001)

    def test_slot_table_is_the_only_writer(self):
        slot = self.table.add(4013, self.premium[0].id)
        self.assertIs(slot, self.state.slots[0])

    def test_failed_chain_penalizes_node_score(self):
        self.stats.success(self.premium[0].fingerprint, latency_ms=200.0)
        self.stats.success(self.premium[1].fingerprint, latency_ms=200.0)
        self.stats.set(self.premium[0].fingerprint, chain_ok=False)
        self.stats.set(self.premium[1].fingerprint, chain_ok=True)
        self.assertGreater(
            self.table.score(self.premium[1]), self.table.score(self.premium[0])
        )


if __name__ == "__main__":
    unittest.main()
