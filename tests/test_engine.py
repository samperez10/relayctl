import json
import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support

from relayd.engines.singbox import (
    DEFAULT_SOCKS_HIGH,
    DEFAULT_SOCKS_LOW,
    SingboxEngine,
    inbound_tag,
    outbound_for,
    selector_tag,
)
from relayd.errors import EngineError
from relayd.slots import SlotTable
from relayd.state import Settings, State, StatsStore


def workspace(folder, *uris, tiers=None):
    registry = support.registry(folder, *uris, tiers=tiers or {})
    state = State(settings=Settings().normalised())
    stats = StatsStore(Path(folder) / "stats.json").load()
    return registry, SlotTable(state, registry, stats), state


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.registry, self.table, self.state = workspace(
            self.folder.name,
            support.reality_uri("1.1.1.1"),
            support.ss_uri("2.2.2.2"),
            support.vmess_uri(),
            tiers={0: "premium", 1: "ss", 2: "custom"},
        )
        self.nodes = self.registry.nodes()
        self.engine = SingboxEngine(
            "sing-box",
            Path(self.folder.name) / "engine.json",
            api_port=19190,
        )

    def test_one_inbound_and_selector_per_engine_port(self):
        slot = self.table.add(4013, self.nodes[0].id)
        render = self.engine.render(self.nodes, self.state.slots)
        count = DEFAULT_SOCKS_HIGH - DEFAULT_SOCKS_LOW + 1
        self.assertEqual(len(render.config["inbounds"]), count)
        self.assertEqual(len(render.config["inbounds"]), 100)
        self.assertEqual(len(render.config["route"]["rules"]), 100)
        self.assertEqual(len(render.node_tags), 3)
        self.assertEqual(render.selectors[slot.socks_port], "sel0")
        self.assertEqual(render.inbounds[slot.socks_port], "s0")

        inbounds = {item["tag"]: item for item in render.config["inbounds"]}
        self.assertEqual(inbounds["s0"]["listen_port"], 4101)
        self.assertEqual(inbounds["s0"]["listen"], "127.0.0.1")
        self.assertEqual(inbounds["s99"]["listen_port"], 4200)

        selectors = {
            item["tag"]: item for item in render.config["outbounds"] if item["type"] == "selector"
        }
        self.assertEqual(len(selectors), 100)
        self.assertEqual(selectors["sel0"]["default"], self.nodes[0].tag)
        self.assertIn(self.nodes[1].tag, selectors["sel0"]["outbounds"])
        # An unassigned selector still has a valid default.
        self.assertEqual(selectors["sel99"]["default"], self.nodes[0].tag)

    def test_assignment_is_written_as_the_selector_default(self):
        self.table.add(4013, self.nodes[0].id)
        second = self.table.add(4014, self.nodes[1].id)
        render = self.engine.render(self.nodes, self.state.slots)
        selectors = {
            item["tag"]: item for item in render.config["outbounds"] if item["type"] == "selector"
        }
        self.assertEqual(selectors["sel1"]["default"], self.nodes[1].tag)
        self.assertEqual(second.socks_port, 4102)

    def test_dynamic_pool_size_limits_inbounds_and_reserves_probe_ports(self):
        slot = self.table.add(4013, self.nodes[0].id)
        render = self.engine.render(self.nodes, self.state.slots, pool_size=32)
        self.assertEqual(len(render.config["inbounds"]), 32)
        self.assertEqual(len(render.config["route"]["rules"]), 32)
        self.assertIn(slot.socks_port, render.selectors)
        # Top 4 ports (4197..4200) are reserved for standby probes.
        for probe_port in range(DEFAULT_SOCKS_HIGH - 3, DEFAULT_SOCKS_HIGH + 1):
            self.assertIn(probe_port, render.selectors)

    def test_slot_pointing_outside_the_node_set_is_refused(self):
        self.table.add(4013, self.nodes[0].id)
        with self.assertRaises(EngineError) as caught:
            self.engine.render(self.nodes[1:], self.state.slots)
        self.assertIn("not in the rendered node set", str(caught.exception))

    def test_empty_node_set_is_refused(self):
        with self.assertRaises(EngineError):
            self.engine.render([], [])

    def test_outbound_shapes(self):
        reality, ss, vmess = self.nodes
        first = outbound_for(reality)
        self.assertEqual(first["type"], "vless")
        self.assertEqual(first["flow"], "xtls-rprx-vision")
        self.assertEqual(first["tls"]["reality"]["public_key"], support.PBK)
        self.assertEqual(first["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(first["tls"]["server_name"], "www.cloudflare.com")

        second = outbound_for(ss)
        self.assertEqual(second["type"], "shadowsocks")
        self.assertEqual(second["method"], "chacha20-ietf-poly1305")
        self.assertEqual(second["password"], "6daLqV3AjUb3")

        third = outbound_for(vmess)
        self.assertEqual(third["type"], "vmess")
        self.assertEqual(third["transport"]["type"], "ws")
        self.assertEqual(third["security"], "auto")

    def test_every_outbound_is_routed_or_a_selector(self):
        self.table.add(4013, self.nodes[0].id)
        render = self.engine.render(self.nodes, self.state.slots)
        tags = {item["tag"] for item in render.config["outbounds"]}
        for rule in render.config["route"]["rules"]:
            self.assertIn(rule["outbound"], tags)
            self.assertEqual(len(rule["inbound"]), 1)
        self.assertFalse(render.config["route"]["auto_detect_interface"])
        clash = render.config["experimental"]["clash_api"]
        self.assertTrue(clash["external_controller"])
        self.assertTrue(clash["secret"])

    def test_httpupgrade_and_hy2_obfs_outbounds(self):
        from relayd.nodes import make_node

        hu = make_node(
            f"vless://{support.UUID}@1.2.3.4:443?security=tls&type=httpupgrade&path=/up&host=cdn.example"
        )
        out_hu = outbound_for(hu)
        self.assertEqual(out_hu["transport"], {"type": "httpupgrade", "path": "/up", "host": "cdn.example"})

        hy = make_node("hy2://pw@1.2.3.4:443?sni=h.example&obfs=salamander&obfs-password=obfspw")
        out_hy = outbound_for(hy)
        self.assertEqual(out_hy["obfs"], {"type": "salamander", "password": "obfspw"})

    def test_tag_helpers(self):
        self.assertEqual(inbound_tag(0), "s0")
        self.assertEqual(selector_tag(99), "sel99")


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.config = Path(self.folder.name) / "engine.json"

    def test_write_is_private_and_valid_json(self):
        _, table, state = workspace(
            self.folder.name, support.reality_uri("1.1.1.1"), tiers={0: "premium"}
        )
        nodes = table.registry.nodes()
        table.add(4013, nodes[0].id)
        engine = SingboxEngine("sing-box", self.config)
        engine.write(engine.render(nodes, state.slots))
        self.assertEqual(stat.S_IMODE(os.stat(self.config).st_mode), 0o600)
        payload = json.loads(self.config.read_text())
        self.assertEqual(payload["inbounds"][0]["listen_port"], 4101)

    def test_missing_binary_is_reported_with_a_hint(self):
        engine = SingboxEngine("/nonexistent/sing-box", self.config)
        engine.write({"log": {}, "inbounds": [], "outbounds": []})
        with self.assertRaises(EngineError) as caught:
            engine.check()
        self.assertIn("sing-box", str(caught.exception))

    def test_rejected_config_reports_stderr(self):
        script = Path(self.folder.name) / "fake-sing-box"
        script.write_text("#!/bin/sh\necho 'bad config' >&2\nexit 1\n")
        script.chmod(0o755)
        engine = SingboxEngine(str(script), self.config)
        engine.write({"log": {}, "inbounds": [], "outbounds": []})
        with self.assertRaises(EngineError) as caught:
            engine.check()
        self.assertIn("bad config", str(caught.exception))

    def test_running_is_false_before_start(self):
        engine = SingboxEngine("sing-box", self.config)
        self.assertFalse(engine.running)


if __name__ == "__main__":
    unittest.main()
