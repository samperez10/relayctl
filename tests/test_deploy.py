"""Checks on the deploy assets themselves.

A unit-file or shell mistake cannot be caught by the Python suite at runtime,
and one reached the droplet: ProtectSystem=strict made /run read-only, so the
daemon died creating its control socket. These tests pin the pairing.
"""
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / "deploy" / "relayd.service"
INSTALL = ROOT / "install.sh"
RUNBOOK = ROOT / "deploy" / "CUTOVER.md"
README = ROOT / "README.md"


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
        self.assertIn("--socket /run/relayd/relayd.sock", command)

    def test_runs_as_unprivileged_service_user(self):
        self.assertEqual(self.unit["User"], "relayd")
        self.assertEqual(self.unit["Group"], "relayd")
        self.assertEqual(self.unit["RuntimeDirectory"], "relayd")
        self.assertEqual(self.unit["RuntimeDirectoryMode"], "0750")
        families = self.unit["RestrictAddressFamilies"].split()
        for needed in ("AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"):
            self.assertIn(needed, families)

    def test_restarts_are_unlimited(self):
        self.assertEqual(self.unit["Restart"], "always")
        self.assertEqual(self.unit["RestartSec"], "3")
        self.assertEqual(self.unit["StartLimitIntervalSec"], "0")
        self.assertEqual(self.unit["StartLimitBurst"], "0")

    def test_credential_file_is_optional(self):
        """A missing env file must not be fatal: every setting has a default."""
        self.assertEqual(self.unit["EnvironmentFile"], "-/etc/relayd/relayd.env")

    def test_a_configuration_error_stops_instead_of_looping(self):
        self.assertEqual(self.unit["RestartPreventExitStatus"], "78")

    def test_read_write_paths_cover_everything_the_daemon_writes(self):
        self.assertEqual(self.unit["ProtectSystem"], "strict")
        writable = self.unit["ReadWritePaths"].split()
        command = self.unit["ExecStart"]
        socket = Path(command.split("--socket ")[1].split()[0])
        state_root = Path(command.split("--root ")[1].split()[0])
        self.assertIn(str(state_root), writable)
        self.assertIn(str(socket.parent), writable)

    def test_engine_gets_enough_file_descriptors(self):
        self.assertEqual(self.unit["LimitNOFILE"], "65535")

    def test_install_target_enables_boot_start(self):
        self.assertIn("WantedBy=multi-user.target", self.text)


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.text = INSTALL.read_text()

    def test_it_is_executable_and_syntactically_valid(self):
        self.assertTrue(INSTALL.exists())
        result = subprocess.run(["bash", "-n", str(INSTALL)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        remote = ROOT / "deploy" / "remote-install.sh"
        self.assertTrue(remote.exists())
        res_sh = subprocess.run(["sh", "-n", str(remote)], capture_output=True, text=True)
        self.assertEqual(res_sh.returncode, 0, res_sh.stderr)

    def test_it_needs_no_arguments_in_the_common_case(self):
        self.assertIn('NODES="$ROOT/seeds/inventory.json"', self.text)
        self.assertIn("--check", self.text)

    def test_it_installs_the_unit_and_the_command(self):
        self.assertIn('install -m 0644 "$ROOT/deploy/relayd.service" "$UNIT"', self.text)
        self.assertIn("/usr/local/bin/relayctl", self.text)
        self.assertIn("systemctl enable relayd", self.text)
        self.assertIn("systemctl daemon-reload", self.text)

    def test_it_waits_for_the_same_socket_the_unit_uses(self):
        self.assertIn("SOCKET=/run/relayd/relayd.sock", self.text)
        self.assertIn("/run/relayd/relayd.sock", UNIT.read_text())

    def test_pins_singbox_enables_bbr_and_supports_atomic_upgrade(self):
        self.assertIn("SINGBOX_VERSION=", self.text)
        self.assertIn("--upgrade", self.text)
        self.assertIn("/etc/sysctl.d/99-relayd-net.conf", self.text)
        self.assertIn("tcp_congestion_control=bbr", self.text)
        self.assertIn("relayd-front", self.text)

    def test_read_password_succeeds_under_set_e_when_env_missing(self):
        script = (
            "set -euo pipefail; "
            "ENV_FILE=/nonexistent/relayd.env; "
            "source <(sed -n '/^read_password()/,/^}/p' install.sh); "
            'val="$(read_password)"; '
            '[ -z "$val" ]'
        )
        result = subprocess.run(
            ["bash", "-c", script], cwd=ROOT, capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_it_freezes_the_legacy_forwarder_out_of_the_way(self):
        self.assertIn("--keep-legacy", self.text)
        self.assertIn("systemctl stop keycash-forwarder", self.text)

    def test_it_copies_and_imports_one_inventory(self):
        self.assertIn("$SEEDS_DIR/inventory.json", self.text)
        self.assertIn("relayctl bootstrap", self.text)

    def test_it_gates_on_the_public_path(self):
        self.assertIn("relayctl test --chain", self.text)
        self.assertIn("GATE=1", self.text)

    def test_swap_is_conditional(self):
        self.assertIn("--no-swap", self.text)
        self.assertIn("MemTotal", self.text)
        self.assertIn("SwapTotal", self.text)


class CredentialPromptTests(unittest.TestCase):
    def setUp(self):
        self.text = INSTALL.read_text()

    def test_it_asks_for_a_username_and_generates_a_secret_per_port(self):
        self.assertIn("proxy username", self.text)
        self.assertIn("one random secret per port", self.text)
        # The shared password is now an exception, not the default.
        self.assertIn("RELAYD_LEGACY_PASSWORD", self.text)
        self.assertIn('if [ -n "${PASSWORD:-}" ]', self.text)

    def test_a_typed_secret_is_read_without_echo(self):
        self.assertIn("read -rs", self.text)

    def test_it_only_asks_with_a_terminal_and_without_yes(self):
        self.assertIn('[ "$YES" = 0 ] && [ -t 0 ]', self.text)
        self.assertIn("--yes|-y)", self.text)

    def test_the_default_username_is_relayd(self):
        self.assertIn("${RELAYD_USER:-${EXISTING_USER:-relayd}}", self.text)
        self.assertNotIn('"keycash"', self.text)

    def test_the_example_env_file_is_gone(self):
        self.assertFalse((ROOT / "deploy" / "relayd.env.example").exists())
        self.assertNotIn("relayd.env.example", RUNBOOK.read_text())

    def test_validation_rejects_colons_and_spaces(self):
        script = (
            "source <(sed -n '/^credential_ok()/,/^}/p' install.sh); "
            "credential_ok relayd || exit 1; "
            "credential_ok 'p@ss-1' || exit 1; "
            "credential_ok 'a:b' && exit 2; "
            "credential_ok 'a b' && exit 3; "
            "credential_ok '' && exit 4; "
            "exit 0"
        )
        result = subprocess.run(
            ["bash", "-c", script], cwd=ROOT, capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class VersionTests(unittest.TestCase):
    def test_one_version_everywhere(self):
        import re
        from relayd import VERSION

        for crate in ("tui", "front"):
            cargo = (ROOT / crate / "Cargo.toml").read_text()
            match = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.MULTILINE)
            self.assertIsNotNone(match, f"{crate}/Cargo.toml has no package version")
            self.assertEqual(match.group(1), VERSION)
        pinned = (ROOT / "deploy" / "tui.version").read_text().strip()
        self.assertEqual(pinned, VERSION, "deploy/tui.version drifted")

    def test_set_version_writes_all_files(self):
        import importlib.util
        from tempfile import TemporaryDirectory

        spec = importlib.util.spec_from_file_location(
            "set_version", ROOT / "scripts" / "set_version.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "src" / "relayd").mkdir(parents=True)
            (root / "tui").mkdir()
            (root / "front").mkdir()
            (root / "src" / "relayd" / "__init__.py").write_text(
                'VERSION = "0.1.0"\nAUTHOR = "xnote12"\n'
            )
            (root / "tui" / "Cargo.toml").write_text(
                '[package]\nname = "relayd-tui"\nversion = "0.1.0"\n'
            )
            (root / "front" / "Cargo.toml").write_text(
                '[package]\nname = "relayd-front"\nversion = "0.1.0"\n'
            )
            module.set_version(root, "9.9.9")
            self.assertIn('VERSION = "9.9.9"', (root / "src" / "relayd" / "__init__.py").read_text())
            self.assertIn('version = "9.9.9"', (root / "tui" / "Cargo.toml").read_text())
            self.assertIn('version = "9.9.9"', (root / "front" / "Cargo.toml").read_text())
            self.assertEqual((root / "deploy" / "tui.version").read_text().strip(), "9.9.9")

    def test_set_version_refuses_a_non_semver(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "set_version_bad", ROOT / "scripts" / "set_version.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with self.assertRaises(SystemExit):
            module.set_version(ROOT, "one.two")


class RunbookTests(unittest.TestCase):
    def test_runbook_describes_the_installer_that_exists(self):
        text = RUNBOOK.read_text()
        self.assertIn("install.sh", text)
        self.assertIn("--check", text)
        self.assertNotIn("deploy/setup.sh", text)

    def test_the_old_installer_is_gone(self):
        self.assertFalse((ROOT / "deploy" / "setup.sh").exists())

    def test_readme_points_at_one_inventory_and_the_installer(self):
        text = README.read_text()
        self.assertIn("seeds/inventory.json", text)
        self.assertIn("merge_seeds.py", text)
        self.assertIn("install.sh", text)
        self.assertNotIn("deploy/setup.sh", text)

    def test_seed_contents_never_enter_git(self):
        ignores = (ROOT / ".gitignore").read_text()
        self.assertIn("seeds/*.json", ignores)


if __name__ == "__main__":
    unittest.main()
