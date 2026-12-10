"""The merge tool: one file, every protocol, no duplicates."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401  (inserts src on sys.path)

from relayd.nodes import Registry, sections

ROOT = Path(__file__).resolve().parents[1]

SS_LIST = [
    {
        "name": "Amsterdam_II",
        "server": "108.181.124.226",
        "port": 443,
        "method": "chacha20-ietf-poly1305",
        "password": "6daLqV3AjUb3",
    },
    {
        "name": "London_II",
        "server": "66.163.117.245",
        "port": 443,
        "method": "chacha20-ietf-poly1305",
        "password": "hI7BcHptawdGDHXayBADYg==",
    },
]


def merge_module():
    spec = importlib.util.spec_from_file_location(
        "merge_seeds", ROOT / "scripts" / "merge_seeds.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.panel = self.root / "panel.json"
        self.panel.write_text(json.dumps(support.panel_payload()))
        self.ss = self.root / "ss.json"
        self.ss.write_text(json.dumps(SS_LIST))
        self.module = merge_module()

    def run_merge(self, *inputs):
        buckets = {}
        report = {"seen": 0, "duplicates": 0, "skipped": 0, "keys": set()}
        for path in inputs:
            self.module.collect(str(path), buckets, report)
        return buckets, report

    def test_sections_are_split_by_protocol(self):
        buckets, report = self.run_merge(self.panel, self.ss)
        self.assertEqual(len(buckets["shadowsocks"]), 2)
        self.assertEqual(len(buckets["vless_reality"]), 2)
        self.assertEqual(len(buckets["vless_xhttp"]), 2)
        self.assertEqual(len(buckets["vmess"]), 1)
        self.assertEqual(report["duplicates"], 0)
        self.assertEqual(report["skipped"], 0)
        self.assertEqual(report["seen"], 7)

    def test_merging_the_same_input_twice_adds_nothing(self):
        buckets, report = self.run_merge(self.panel, self.panel, self.ss)
        total = sum(len(entries) for entries in buckets.values())
        self.assertEqual(total, 7)
        self.assertEqual(report["duplicates"], 5)  # the panel comes twice

    def test_shadowsocks_entries_without_a_uri_are_kept(self):
        buckets, _ = self.run_merge(self.ss)
        entry = buckets["shadowsocks"][0]
        self.assertEqual(entry["name"], "Amsterdam_II")
        self.assertEqual(entry["password"], "6daLqV3AjUb3")

    def test_written_file_is_private_and_reimportable(self):
        out = self.root / "inventory.json"
        self.module.main(
            ["--ss", str(self.ss), "--panel", str(self.panel), "--out", str(out)]
        )
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        document = json.loads(out.read_text())
        names = [name for name, _scheme, _entries in sections(document)]
        self.assertEqual(
            names, ["vless_reality", "vless_xhttp", "vmess", "shadowsocks"]
        )

        registry = Registry(self.root / "nodes.json").load()
        report = registry.import_payload(document, source="inventory")
        # 2 reality + 2 ss + 1 vmess; the 2 xhttp entries are counted, not added.
        self.assertEqual(report.as_dict()["added_count"], 5)
        self.assertEqual(sum(report.skipped.values()), 2)

    def test_check_mode_writes_nothing(self):
        out = self.root / "never.json"
        self.module.main(
            [
                "--ss",
                str(self.ss),
                "--panel",
                str(self.panel),
                "--out",
                str(out),
                "--check",
            ]
        )
        self.assertFalse(out.exists())

    def test_empty_inputs_fail_loudly(self):
        empty = self.root / "empty.json"
        empty.write_text("{}")
        with self.assertRaises(SystemExit):
            self.module.main(["--panel", str(empty), "--out", str(self.root / "x.json")])

    def test_missing_input_fails_loudly(self):
        with self.assertRaises(SystemExit) as caught:
            self.module.main(["--panel", str(self.root / "absent.json")])
        self.assertIn("cannot read", str(caught.exception))


class SectionAliasTests(unittest.TestCase):
    """Hand-written files use whatever spelling looks natural."""

    def test_hyphens_and_capitalisation_are_accepted(self):
        payload = {
            "Shadowsocks": SS_LIST[:1],
            "vless-reality": [
                {"zone": "premium_de", "uri": support.reality_uri("152.53.127.196")}
            ],
        }
        with TemporaryDirectory() as folder:
            registry = Registry(Path(folder) / "nodes.json").load()
            report = registry.import_payload(payload, source="hand")
            self.assertEqual(report.as_dict()["added_count"], 2)
            tiers = sorted(node.tier for node in registry.nodes())
            self.assertEqual(tiers, ["premium", "ss"])

    def test_protocol_field_wins_over_the_section_name(self):
        payload = {
            "nodes": [
                {"protocol": "shadowsocks", **SS_LIST[0]},
                {"protocol": "vless", "uri": support.reality_uri("152.53.127.196")},
            ]
        }
        with TemporaryDirectory() as folder:
            registry = Registry(Path(folder) / "nodes.json").load()
            report = registry.import_payload(payload, source="hand")
            self.assertEqual(report.as_dict()["added_count"], 2)


if __name__ == "__main__":
    unittest.main()
