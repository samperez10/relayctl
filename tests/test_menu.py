"""Menu rendering and the plain REPL. No terminal is required for any of it."""

import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

import support  # noqa: F401

from relayctl import menu, render, tui


PORT_ROW = {
    "port": 4013,
    "bind_ip": "0.0.0.0",
    "socks_port": 4101,
    "node": "vl-au-sydney",
    "label": "Australia",
    "tier": "premium",
    "scheme": "vless",
    "server": "139.99.202.40",
    "exit_ip": "139.99.202.40",
    "latency_ms": 196.4,
    "chain_ok": True,
    "chain_ms": 900.0,
    "failures": 0,
    "healthy": True,
    "pinned": False,
    "bound": True,
    "backups": ["vl-b", "vl-c"],
    "tunnels": 2,
    "configured": True,
}


class StatusTests(unittest.TestCase):
    def test_line_names_the_version_and_the_author(self):
        line = render.status_line({"slots": 25, "nodes": 112, "engine": {"running": True}})
        self.assertIn("relayd 0.2.0", line)
        self.assertIn("by xnote12", line)
        self.assertIn("engine up", line)

    def test_engine_down_is_visible(self):
        line = render.status_line({"engine": {"running": False}})
        self.assertIn("engine down", line)

    def test_narrow_terminals_drop_fields_instead_of_cutting_words(self):
        status = {
            "slots": 25,
            "nodes": 112,
            "engine": {"running": True},
            "front": {"tunnels": 3},
            "username": "relayd",
            "rejected": 2,
        }
        wide = render.status_line(status, width=200)
        self.assertIn("user relayd", wide)
        narrow = render.status_line(status, width=70)
        self.assertNotIn("user relayd", narrow)
        self.assertNotIn("refused", narrow)
        self.assertEqual(len(narrow), len(narrow.strip()))


class PortTableTests(unittest.TestCase):
    def test_wide_shows_exit_latency_and_path(self):
        block = render.ports_block([PORT_ROW], 110)
        line = block.body[0]
        self.assertIn("139.99.202.40", line)
        self.assertIn("196", line)
        self.assertIn("pass", line)
        self.assertIn("2", line)

    def test_narrow_drops_columns(self):
        narrow = render.port_columns(52)
        names = [name for name, _ in narrow]
        self.assertIn("port", names)
        self.assertNotIn("exit", names)

    def test_empty_state_says_what_to_do(self):
        block = render.ports_block([], 80)
        self.assertTrue(any("no ports assigned" in line for line in block.body))

    def test_state_markers(self):
        row = dict(PORT_ROW, healthy=False, failures=3, bound=False, pinned=True)
        values = render.port_values(row)
        self.assertEqual(values["state"], "down3!P")

    def test_unmeasured_port_shows_dashes(self):
        values = render.port_values(dict(PORT_ROW, latency_ms=None, chain_ok=None, exit_ip=""))
        self.assertEqual(values["ms"], "-")
        self.assertEqual(values["path"], "-")
        self.assertEqual(values["exit"], "-")

    def test_long_node_is_truncated_with_a_marker(self):
        row = dict(PORT_ROW, node="x" * 60)
        line = render.ports_block([row], 60).body[0]
        self.assertIn("~", line)
        self.assertLessEqual(len(line), 61)


class NodeTableTests(unittest.TestCase):
    def row(self, **overrides):
        base = {
            "id": "vl-au",
            "tier": "premium",
            "scheme": "vless",
            "server": "139.99.202.40",
            "latency_ms": 190.0,
            "score": 98.1,
            "enabled": True,
            "assigned": False,
            "in_engine": True,
            "quarantined": False,
        }
        base.update(overrides)
        return base

    def test_state_labels(self):
        self.assertEqual(render.node_values(self.row())["state"], "ready")
        self.assertEqual(render.node_values(self.row(enabled=False))["state"], "off")
        self.assertEqual(render.node_values(self.row(quarantined=True))["state"], "quarantined")
        self.assertEqual(render.node_values(self.row(assigned=True))["state"], "in use")
        self.assertEqual(
            render.node_values(self.row(in_engine=False))["state"], "idle"
        )

    def test_pagination_info_appears_only_when_it_overflows(self):
        rows = [self.row(id=f"vl-{index}") for index in range(30)]
        block = render.nodes_block(rows, 90, offset=0, limit=10)
        self.assertTrue(any("1-10 of 30" in line for line in block.info))
        short = render.nodes_block(rows[:3], 90, offset=0, limit=10)
        self.assertEqual(short.info, [])

    def test_empty_inventory_points_at_import(self):
        block = render.nodes_block([], 80)
        self.assertTrue(any("import" in line for line in block.body))


class LiveTests(unittest.TestCase):
    def test_unavailable_engine(self):
        block = render.live_block({"available": False})
        self.assertTrue(any("not running" in line for line in block.body))

    def test_no_connections(self):
        block = render.live_block({"available": True, "connections": []})
        self.assertTrue(any("no active tunnels" in line for line in block.body))

    def test_rows_and_totals(self):
        data = {
            "available": True,
            "upload": 2048,
            "download": 5 * 1048576,
            "connections": [
                {
                    "port": 4013,
                    "node": "vl-au",
                    "host": "example.com",
                    "destination": "1.2.3.4:443",
                    "upload": 100,
                    "download": 200,
                }
            ],
        }
        block = render.live_block(data, 100)
        self.assertIn("4013", block.body[0])
        self.assertIn("example.com", block.body[0])
        self.assertIn("5.0M", block.info[0])

    def test_human_bytes(self):
        self.assertEqual(render.human_bytes(0), "0B")
        self.assertEqual(render.human_bytes(2048), "2.0K")
        self.assertEqual(render.human_bytes(None), "0")


class SecretsTests(unittest.TestCase):
    def test_user_and_legacy_grace_are_shown(self):
        data = {
            "username": "relayd",
            "legacy_grace_s": 600,
            "ports": [{"port": 4013, "configured": True, "age_s": 30, "grace_s": 0}],
        }
        block = render.secrets_block(data, 90)
        self.assertIn("user relayd", block.info[0])
        self.assertTrue(any("legacy" in line for line in block.info))
        self.assertIn("4013", block.body[0])

    def test_missing_secret_is_loud(self):
        block = render.secrets_block(
            {"username": "relayd", "ports": [{"port": 4013, "configured": False}]}, 90
        )
        self.assertIn("MISSING", block.body[0])


class AppTests(unittest.TestCase):
    """Navigation logic, without a terminal."""

    def client(self):
        class FakeClient:
            def __init__(self):
                self.asked = []

            def call(self, op, **kwargs):
                self.asked.append(op)
                return {
                    "status": {
                        "slots": 1,
                        "nodes": 2,
                        "engine": {"running": True},
                        "front": {"tunnels": 0},
                    },
                    "ports": [PORT_ROW],
                    "nodes": [],
                    "live": {"available": True, "connections": []},
                    "cred.list": {"username": "relayd", "ports": []},
                    "export": "host:4013:relayd:secret\n",
                    "settings.get": {"probe_interval": 60},
                    "firewall": {"rules": ["ufw allow ..."], "ports": [4013]},
                }.get(op, {})

        return FakeClient()

    def test_digits_switch_screens_and_reset_selection(self):
        app = tui.App(self.client())
        app.refresh()
        self.assertEqual(app.screen, "ports")
        for number, name, _label, _description in tui.SCREENS:
            app.selected = 4
            app.on_key(ord(number))
            self.assertEqual(app.screen, name)
            self.assertEqual(app.selected, 0)

    def test_q_quits_from_a_screen(self):
        app = tui.App(self.client())
        app.on_key(ord("q"))
        self.assertFalse(app.running)

    def test_b_returns_from_detail(self):
        app = tui.App(self.client())
        app.refresh()
        app.do_detail()
        self.assertEqual(app.screen, "detail")
        self.assertTrue(app.text)
        app.on_key(ord("b"))
        self.assertEqual(app.screen, "ports")

    def test_selection_clamps_at_the_ends(self):
        app = tui.App(self.client())
        app.refresh()
        app.on_key(ord("j"))
        self.assertEqual(app.selected, 0)
        app.on_key(ord("k"))
        self.assertEqual(app.selected, 0)

    def test_current_row_matches_the_selection(self):
        app = tui.App(self.client())
        app.refresh()
        self.assertEqual(app.current_row()["port"], 4013)

    def test_help_screen_exists(self):
        app = tui.App(self.client())
        app.on_key(ord("?"))
        self.assertEqual(app.screen, "help")
        self.assertTrue(app.block.body)


class PlainTests(unittest.TestCase):
    def client(self):
        class FakeClient:
            def call(self, op, **kwargs):
                return {
                    "status": {
                        "slots": 1,
                        "nodes": 1,
                        "engine": {"running": True},
                        "front": {"tunnels": 0},
                    },
                    "ports": [PORT_ROW],
                    "nodes": [],
                    "cred.list": {"username": "relayd", "ports": []},
                    "live": {"available": True, "connections": []},
                    "export": "203.0.113.9:4013:relayd:secret\n",
                    "settings.get": {"probe_interval": 60},
                    "firewall": {"rules": ["ufw allow from 1.2.3.4"]},
                }.get(op, {})

        return FakeClient()

    def test_header_is_printed_once_and_commands_work(self):
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=["ports", "?", "nope", "q"]):
            with redirect_stdout(output):
                code = menu.run_plain(self.client())
        text = output.getvalue()
        self.assertEqual(code, 0)
        self.assertEqual(text.count("relayd 0.2.0"), 1)
        self.assertIn("4013", text)
        self.assertIn("unknown command", text)
        self.assertIn("q          quit", text)

    def test_eof_exits_cleanly(self):
        with mock.patch("builtins.input", side_effect=EOFError):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(menu.run_plain(self.client()), 0)

    def test_missing_daemon_reports_and_exits_nonzero(self):
        class Dead:
            def call(self, op, **kwargs):
                from relayd.errors import ControlError

                raise ControlError("daemon is not running")

        output = io.StringIO()
        with redirect_stdout(output):
            code = menu.run_plain(Dead())
        self.assertEqual(code, 1)
        self.assertIn("not running", output.getvalue())


if __name__ == "__main__":
    unittest.main()
