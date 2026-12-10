"""Checks on the deploy assets themselves.

A unit-file mistake cannot be caught by the Python suite at runtime, and this
one reached the droplet: ``ProtectSystem=strict`` makes ``/run`` read-only, so
the daemon died creating its control socket. These tests pin the pairing so it
cannot regress.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / "deploy" / "relayd.service"
SETUP = ROOT / "deploy" / "setup.sh"


def directives(path):
    """Parse ``Key=Value`` lines, keeping comments and blank lines out."""
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


class UnitFileTests(unittest.TestCase):
    def setUp(self):
        self.text = UNIT.read_text()
        self.unit = directives(UNIT)

    def test_execstart_runs_the_daemon_with_the_expected_paths(self):
        command = self.unit["ExecStart"]
        self.assertIn("-m relayd run", command)
        self.assertIn("--root /etc/relayd", command)
        self.assertIn("--socket /run/relayd.sock", command)

    def test_restarts_are_unlimited(self):
        self.assertEqual(self.unit["Restart"], "always")
        self.assertEqual(self.unit["RestartSec"], "3")
        self.assertEqual(self.unit["StartLimitIntervalSec"], "0")
        self.assertEqual(self.unit["StartLimitBurst"], "0")

    def test_credential_comes_from_the_env_file(self):
        self.assertEqual(self.unit["EnvironmentFile"], "/etc/relayd/relayd.env")

    def test_read_write_paths_cover_everything_the_daemon_writes(self):
        self.assertEqual(self.unit["ProtectSystem"], "strict")
        writable = self.unit["ReadWritePaths"].split()
        socket = Path(self.unit["ExecStart"].split("--socket ")[1].split()[0])
        state_root = Path(self.unit["ExecStart"].split("--root ")[1].split()[0])
        self.assertIn(str(state_root), writable)
        # The socket's directory must be writable or startup dies with EROFS.
        self.assertIn(str(socket.parent), writable)

    def test_engine_gets_enough_file_descriptors(self):
        self.assertEqual(self.unit["LimitNOFILE"], "65535")

    def test_install_target_enables_boot_start(self):
        self.assertIn("WantedBy=multi-user.target", self.text)


class SetupScriptTests(unittest.TestCase):
    def setUp(self):
        self.text = SETUP.read_text()

    def test_it_installs_the_unit_and_reloads(self):
        self.assertIn("deploy/relayd.service", self.text)
        self.assertIn("systemctl daemon-reload", self.text)
        self.assertIn("systemctl enable relayd", self.text)
        self.assertIn("systemctl restart relayd", self.text)

    def test_it_waits_for_the_same_socket_the_unit_uses(self):
        self.assertIn("/run/relayd.sock", self.text)
        self.assertIn("/run/relayd.sock", UNIT.read_text())

    def test_it_adds_swap_only_on_small_hosts(self):
        self.assertIn("--no-swap", self.text)
        self.assertIn("MemTotal", self.text)
        self.assertIn("SwapTotal", self.text)

    def test_it_honours_an_inherited_password(self):
        self.assertIn("${RELAYD_PASSWORD:-}", self.text)

    def test_it_stops_the_legacy_forwarder_unless_told_not_to(self):
        self.assertIn("--keep-legacy", self.text)
        self.assertIn("keycash-forwarder", self.text)

    def test_shell_syntax_is_valid(self):
        import subprocess

        result = subprocess.run(
            ["bash", "-n", str(SETUP)], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class CommandTests(unittest.TestCase):
    def test_setup_installs_a_relayctl_command(self):
        text = SETUP.read_text()
        self.assertIn("/usr/local/bin/relayctl", text)
        self.assertIn("-m relayctl", text)

    def test_runbook_uses_the_command_that_is_installed(self):
        runbook = (ROOT / "deploy" / "CUTOVER.md").read_text()
        self.assertIn("relayctl ports", runbook)
        self.assertIn("/usr/local/bin/relayctl", SETUP.read_text())

    def test_readme_documents_the_swap_behaviour(self):
        text = (ROOT / "README.md").read_text()
        self.assertIn("swap", text.lower())
        self.assertIn("--no-swap", text)


if __name__ == "__main__":
    unittest.main()
