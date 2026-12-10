import json
import os
import stat
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401  (inserts src on sys.path)

from relayd.errors import NodeError, StateError, UnknownNode
from relayd.nodes import (
    Registry,
    fingerprint,
    make_node,
    parse_uri,
    tag_for,
)


class VlessTests(unittest.TestCase):
    def test_reality_link_is_parsed_in_full(self):
        params = parse_uri(support.reality_uri())
        self.assertEqual(params.scheme, "vless")
        self.assertEqual(params.server, "152.53.127.196")
        self.assertEqual(params.port, 443)
        self.assertEqual(params.uuid, support.UUID)
        self.assertEqual(params.pbk, support.PBK)
        self.assertEqual(params.sid, support.SID)
        self.assertEqual(params.sni, "www.cloudflare.com")
        self.assertEqual(params.security, "reality")
        self.assertEqual(params.transport, "tcp")
        self.assertEqual(params.flow, "xtls-rprx-vision")
        self.assertEqual(params.fp, "chrome")

    def test_reality_without_public_key_is_refused(self):
        with self.assertRaises(NodeError) as caught:
            parse_uri(support.reality_uri().replace("&pbk=" + support.PBK, ""))
        self.assertIn("public key", str(caught.exception))

    def test_xhttp_is_refused_with_an_actionable_message(self):
        with self.assertRaises(NodeError) as caught:
            parse_uri(support.xhttp_uri())
        self.assertIn("xray", str(caught.exception))

    def test_non_uuid_user_info_is_refused(self):
        with self.assertRaises(NodeError):
            parse_uri("vless://not-a-uuid@1.2.3.4:443?security=none")

    def test_fingerprint_includes_the_transport(self):
        server = "152.53.127.196"
        reality = parse_uri(support.reality_uri(server))
        ws = parse_uri(
            f"vless://{support.UUID}@{server}:443?security=tls&type=ws&path=/a&sni=a.example"
        )
        self.assertNotEqual(fingerprint(reality), fingerprint(ws))
        self.assertEqual(
            fingerprint(reality), fingerprint(parse_uri(support.reality_uri(server)))
        )

    def test_ipv6_hosts_are_split_correctly(self):
        params = parse_uri("vless://" + support.UUID + "@[2001:db8::1]:443?security=none")
        self.assertEqual(params.server, "2001:db8::1")
        self.assertEqual(params.port, 443)


class ShadowsocksTests(unittest.TestCase):
    def test_sip002_with_base64_userinfo(self):
        params = parse_uri(support.ss_uri())
        self.assertEqual(params.scheme, "ss")
        self.assertEqual(params.method, "chacha20-ietf-poly1305")
        self.assertEqual(params.password, "6daLqV3AjUb3")
        self.assertEqual(params.server, "108.181.124.226")

    def test_sip002_with_plain_userinfo(self):
        params = parse_uri("ss://aes-256-gcm:pw@198.51.100.7:8388#Plain")
        self.assertEqual(params.method, "aes-256-gcm")
        self.assertEqual(params.password, "pw")

    def test_legacy_base64_payload(self):
        params = parse_uri(support.ss_legacy_uri())
        self.assertEqual(params.server, "198.51.100.7")
        self.assertEqual(params.port, 8388)
        self.assertEqual(params.method, "aes-256-gcm")

    def test_plugin_links_are_refused_rather_than_misconfigured(self):
        with self.assertRaises(NodeError) as caught:
            parse_uri(support.ss_uri().replace("#", "?plugin=obfs-local#"))
        self.assertIn("plugin", str(caught.exception))


class VmessTests(unittest.TestCase):
    def test_base64_json_payload(self):
        params = parse_uri(support.vmess_uri())
        self.assertEqual(params.scheme, "vmess")
        self.assertEqual(params.server, "support.zoom.us")
        self.assertEqual(params.port, 443)
        self.assertEqual(params.transport, "ws")
        self.assertEqual(params.security, "tls")
        self.assertEqual(params.host, "vpn.example.com")

    def test_uri_form(self):
        params = parse_uri(
            "vmess://" + support.UUID + "@198.51.100.4:443?type=ws&security=tls&sni=a.example"
        )
        self.assertEqual(params.server, "198.51.100.4")
        self.assertEqual(params.security, "tls")

    def test_garbage_payload(self):
        with self.assertRaises(NodeError):
            parse_uri("vmess://not-base64-not-json")


class HysteriaTests(unittest.TestCase):
    def test_password_and_insecure(self):
        params = parse_uri(support.hysteria2_uri())
        self.assertEqual(params.scheme, "hysteria2")
        self.assertEqual(params.password, "hunter2")
        self.assertTrue(params.insecure)


class IdentityTests(unittest.TestCase):
    def test_ids_are_readable_and_unique(self):
        first = make_node(support.reality_uri("152.53.127.196"))
        second = make_node(support.reality_uri("152.53.127.196"), existing={first.id})
        self.assertEqual(first.id, "vl-152-53-127-196")
        self.assertEqual(second.id, "vl-152-53-127-196-2")

    def test_ss_ids_prefer_the_label(self):
        node = make_node(support.ss_uri())
        self.assertEqual(node.id, "ss-amsterdam-ii")

    def test_engine_tags_are_stable_and_safe(self):
        node = make_node(support.ss_uri())
        self.assertEqual(tag_for(node), "n_ss_amsterdam_ii")

    def test_unknown_tier_is_refused(self):
        with self.assertRaises(NodeError):
            make_node(support.reality_uri(), tier="nonsense")


class RegistryTests(unittest.TestCase):
    def test_roundtrip_and_dedupe(self):
        with TemporaryDirectory() as folder:
            store = Registry(Path(folder) / "nodes.json")
            store.load()
            node, created = store.add_uri(support.reality_uri(), tier="premium")
            self.assertTrue(created)
            again, created_again = store.add_uri(support.reality_uri(), tier="free")
            self.assertFalse(created_again)
            self.assertEqual(again.id, node.id)
            self.assertEqual(again.tier, "premium")  # the first import wins
            store.save()

            reloaded = Registry(Path(folder) / "nodes.json").load()
            self.assertEqual([item.id for item in reloaded.nodes()], [node.id])
            self.assertEqual(reloaded.get(node.id).fingerprint, node.fingerprint)

    def test_file_is_private(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "nodes.json"
            store = Registry(path)
            store.load()
            store.add_uri(support.reality_uri())
            store.save()
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)

    def test_corrupt_registry_is_reported_not_ignored(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "nodes.json"
            path.write_text('{"nodes": "nope"}')
            with self.assertRaises(StateError):
                Registry(path).load()
            path.write_text('["not-an-object"]')
            with self.assertRaises(StateError):
                Registry(path).load()

    def test_missing_node_raises_unknown(self):
        with TemporaryDirectory() as folder:
            store = Registry(Path(folder) / "nodes.json").load()
            with self.assertRaises(UnknownNode):
                store.get("vl-nope")

    def test_panel_payload_skips_xhttp_and_keeps_the_rest(self):
        with TemporaryDirectory() as folder:
            store = Registry(Path(folder) / "nodes.json").load()
            report = store.import_payload(support.panel_payload(), source="panel.json")
            self.assertEqual(report.as_dict()["added_count"], 3)
            self.assertEqual(len(report.added), 3)
            tiers = sorted(node.tier for node in report.added)
            self.assertEqual(tiers, ["custom", "premium", "premium"])
            skipped = " ".join(report.skipped)
            self.assertIn("xray", skipped)
            self.assertEqual(sum(report.skipped.values()), 2)

    def test_ss_payload_shape_is_accepted(self):
        with TemporaryDirectory() as folder:
            store = Registry(Path(folder) / "nodes.json").load()
            report = store.import_payload(
                [
                    {
                        "name": "Amsterdam_II",
                        "server": "108.181.124.226",
                        "port": 443,
                        "method": "chacha20-ietf-poly1305",
                        "password": "6daLqV3AjUb3",
                    }
                ],
                source="ss.json",
            )
            self.assertEqual(report.as_dict()["added_count"], 1)
            node = report.added[0]
            self.assertEqual(node.tier, "ss")
            self.assertEqual(node.params.method, "chacha20-ietf-poly1305")
            self.assertEqual(node.label, "Amsterdam_II")

    def test_text_and_subscription_import(self):
        import base64

        with TemporaryDirectory() as folder:
            store = Registry(Path(folder) / "nodes.json").load()
            blob = base64.b64encode(
                "\n".join([support.reality_uri("1.1.1.1"), support.ss_uri("2.2.2.2")]).encode()
            ).decode()
            report = store.import_text(blob, source="sub")
            self.assertEqual(report.as_dict()["added_count"], 2)
            self.assertEqual(len(store.nodes()), 2)

    def test_dry_run_changes_nothing(self):
        with TemporaryDirectory() as folder:
            store = Registry(Path(folder) / "nodes.json").load()
            report = store.import_payload(support.panel_payload(), dry_run=True)
            self.assertEqual(report.as_dict()["added_count"], 3)
            self.assertEqual(store.nodes(), [])

    def test_disable_remove_and_prune(self):
        with TemporaryDirectory() as folder:
            store = Registry(Path(folder) / "nodes.json").load()
            node, _ = store.add_uri(support.reality_uri(), tier="premium")
            store.set_enabled(node.id, False)
            self.assertFalse(store.get(node.id).enabled)
            gone = store.prune(disabled_only=True, older_than=0)
            self.assertEqual([item.id for item in gone], [node.id])
            self.assertEqual(store.nodes(), [])


class PaletteTests(unittest.TestCase):
    def test_every_scheme_in_the_inventory_parses(self):
        uris = [
            support.reality_uri(),
            support.ss_uri(),
            support.ss_legacy_uri(),
            support.vmess_uri(),
            support.hysteria2_uri(),
        ]
        for uri in uris:
            params = parse_uri(uri)
            self.assertIn(params.scheme, ("vless", "ss", "vmess", "hysteria2"))

    def test_registry_json_can_be_reimported(self):
        with TemporaryDirectory() as folder:
            first = Registry(Path(folder) / "nodes.json").load()
            first.add_uri(support.reality_uri(), tier="premium")
            first.save()
            payload = json.loads((Path(folder) / "nodes.json").read_text())

            second = Registry(Path(folder) / "second.json").load()
            report = second.import_payload(payload, source="copy")
            self.assertEqual(report.as_dict()["added_count"], 1)
            self.assertEqual(second.nodes()[0].tier, "premium")


if __name__ == "__main__":
    unittest.main()
