import asyncio
import base64
import json
import os
import stat
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401
from fakes import FakeSocks

from relayctl.cli import main as cli_main
from relayd.errors import FrontError
from relayd.front import Credential, Limits
from relayd.front_rust import RustFront
from relayd.service import Service

ROOT = Path(__file__).resolve().parents[1]
RUST_FRONT_BIN = ROOT / "front" / "target" / "debug" / "relayd-front"


class EchoServer:
    def __init__(self):
        self.server = None
        self.port = 0

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    @staticmethod
    async def _handle(reader, writer):
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()


def _basic(user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Proxy-Authorization: Basic {token}\r\n"


def _free_port():
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class RustFrontIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        if not RUST_FRONT_BIN.is_file():
            self.skipTest(f"relayd-front binary not built at {RUST_FRONT_BIN}")
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.echo = await EchoServer().start()
        self.addAsyncCleanup(self.echo.stop)
        self.socks = await FakeSocks(self.echo.port).start()
        self.addAsyncCleanup(self.socks.stop)
        self.front = RustFront(
            str(RUST_FRONT_BIN),
            Path(self.folder.name) / "front.sock",
            Limits(per_slot_cap=1, dial=1.0, auth_fail_limit=3, auth_fail_window=60.0),
            log_path=Path(self.folder.name) / "front.log",
        )
        await self.front.start()
        self.addAsyncCleanup(self.front.stop)

    async def _connect_request(self, front_port, request_bytes):
        reader, writer = await asyncio.open_connection("127.0.0.1", front_port)
        writer.write(request_bytes)
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3.0)
        return reader, writer, head

    async def test_connect_auth_hot_rotation_and_stats(self):
        port = _free_port()
        cred = Credential("relayd", ("secret-1",))
        await self.front.bind("127.0.0.1", port, self.socks.port, cred)
        self.assertIn(("127.0.0.1", port), self.front.bound)
        self.assertTrue(self.front.authenticated("127.0.0.1", port))

        req = (
            f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\n"
            + _basic("relayd", "secret-1")
            + "\r\n"
        ).encode()
        reader, writer, head = await self._connect_request(port, req)
        try:
            self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
            writer.write(b"hello-rust-front")
            await writer.drain()
            data = await asyncio.wait_for(reader.readexactly(16), 3.0)
            self.assertEqual(data, b"hello-rust-front")
        finally:
            writer.close()

        # Hot-rotate with expiring grace secret.
        rotated = Credential(
            "relayd", ("secret-2",), expiring=[("secret-1", time.time() + 60.0)]
        )
        self.front.set_credential("127.0.0.1", port, rotated)

        for pw in ("secret-2", "secret-1"):
            req2 = (
                f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\n"
                + _basic("relayd", pw)
                + "\r\n"
            ).encode()
            r, w, h = await self._connect_request(port, req2)
            w.close()
            self.assertTrue(h.startswith(b"HTTP/1.1 200"), h)

    async def test_bad_credential_challenges_and_trips_rate_limit(self):
        port = _free_port()
        await self.front.bind("127.0.0.1", port, self.socks.port, Credential("relayd", ("ok",)))

        bad = (
            f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\n"
            + _basic("relayd", "wrong")
            + "\r\n"
        ).encode()
        # First 2 attempts get 407 challenge; 3rd hits auth_fail_limit=3 and closes silently.
        for _ in range(2):
            r, w, h = await self._connect_request(port, bad)
            w.close()
            self.assertIn(b"407 Proxy Authentication Required", h)

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(bad)
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(64), 2.0)
        writer.close()
        self.assertEqual(reply, b"")

        await self.front.refresh_stats()
        self.assertEqual(self.front.rejected, 3)

    async def test_plain_http_strips_proxy_authorization_header(self):
        port = _free_port()
        await self.front.bind("127.0.0.1", port, self.socks.port, Credential("relayd", ("secret",)))

        raw = (
            f"GET http://127.0.0.1:{self.echo.port}/ping?x=1 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.echo.port}\r\n"
            + _basic("relayd", "secret")
            + "Proxy-Connection: keep-alive\r\n"
            + "X-Test: yes\r\n\r\n"
        ).encode()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(raw)
        await writer.drain()
        # EchoServer echoes back the rewritten upstream HTTP request.
        echoed = await asyncio.wait_for(reader.read(4096), 3.0)
        writer.close()
        self.assertIn(b"GET /ping?x=1 HTTP/1.1\r\n", echoed)
        self.assertIn(b"X-Test: yes\r\n", echoed)
        self.assertNotIn(b"Proxy-Authorization", echoed)
        self.assertNotIn(b"Proxy-Connection", echoed)

    async def test_rebind_and_slot_busy_503(self):
        p1, p2 = _free_port(), _free_port()
        cred = Credential("relayd", ("pw",))
        await self.front.rebind({("127.0.0.1", p1): (self.socks.port, cred)})
        self.assertEqual(self.front.ports, [p1])
        await self.front.rebind(
            {
                ("127.0.0.1", p1): (self.socks.port, cred),
                ("127.0.0.1", p2): (self.socks.port, cred),
            }
        )
        self.assertEqual(self.front.ports, sorted([p1, p2]))

        # Hold the single slot permit on p1, then send a second request -> 503 slot-busy.
        req = (
            f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\n"
            + _basic("relayd", "pw")
            + "\r\n"
        ).encode()
        r1, w1, h1 = await self._connect_request(p1, req)
        self.assertTrue(h1.startswith(b"HTTP/1.1 200"), h1)
        try:
            r2, w2, h2 = await self._connect_request(p1, req)
            w2.close()
            self.assertIn(b"503 Service Unavailable", h2)
            self.assertIn(b"X-Relay: slot-busy", h2)
        finally:
            w1.close()

        # Drain closes listeners cleanly.
        await self.front.drain(0.5)
        self.assertEqual(self.front.bound, set())

    async def test_service_falls_back_to_python_when_binary_missing(self):
        service = Service(self.folder.name, front_binary="/nonexistent/relayd-front")
        front = await service._init_front()
        self.assertEqual(front.kind, "python")

    async def test_rust_front_set_allowlist_rpc_and_loopback_bypass(self):
        port = _free_port()
        cred = Credential("relayd", ("pw",))
        await self.front.bind("127.0.0.1", port, self.socks.port, cred)

        # Enforce an allowlist that does not include loopback explicitly;
        # loopback still passes so local `relayctl test --chain` keeps working.
        self.front.set_allowlist(True, ["35.94.50.168"])
        req = (
            f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\n"
            + _basic("relayd", "pw")
            + "\r\n"
        ).encode()
        r, w, h = await self._connect_request(port, req)
        w.close()
        self.assertTrue(h.startswith(b"HTTP/1.1 200"), h)

        # Invalid CIDR is rejected by relayd-front.
        with self.assertRaises(FrontError):
            self.front.set_allowlist(True, ["not-an-ip"])


class AllowlistAndUfwSyncTests(unittest.TestCase):
    def test_python_front_allowlist_enforcement_and_mapped_ipv6(self):
        from relayd.front import Front

        front = Front()
        front.set_allowlist(True, ["35.94.50.168", "10.20.0.0/16"])
        self.assertTrue(front._ip_allowed(("35.94.50.168", 50000)))
        self.assertTrue(front._ip_allowed(("::ffff:35.94.50.168", 50000)))
        self.assertTrue(front._ip_allowed(("10.20.3.4", 50000)))
        self.assertTrue(front._ip_allowed(("127.0.0.1", 50000)))
        self.assertFalse(front._ip_allowed(("35.94.50.169", 50000)))

        # Enforced with empty list blocks non-loopback (all unchecked).
        front.set_allowlist(True, [])
        self.assertFalse(front._ip_allowed(("35.94.50.168", 50000)))
        self.assertTrue(front._ip_allowed(("127.0.0.1", 50000)))

        # Unenforced allows any peer.
        front.set_allowlist(False, [])
        self.assertTrue(front._ip_allowed(("35.94.50.169", 50000)))

    def test_sync_ufw_only_touches_relayd_allow_rules_in_reverse_order(self):
        from types import SimpleNamespace
        from relayctl.firewall_sync import sync_ufw

        sample = (
            "Status: active\n\n"
            "[ 1] 22/tcp                     ALLOW IN    Anywhere\n"
            "[ 2] 4001:4100/tcp              ALLOW IN    1.1.1.1                    # relayd-allow\n"
            "[ 3] 4001:4100/tcp              ALLOW IN    2.2.2.2                    # manual\n"
            "[ 4] 4001:4100/tcp              ALLOW IN    3.3.3.3                    # relayd-allow\n"
            "[ 5] 4001:4100/tcp              ALLOW IN    35.94.50.168               # relayd-allow\n"
        )
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[1:] == ["status", "numbered"]:
                return SimpleNamespace(returncode=0, stdout=sample, stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        res = sync_ufw(
            ["35.94.50.168", "198.51.100.0/24"],
            4001,
            4100,
            runner=fake_run,
            euid=0,
            ufw_bin="/usr/sbin/ufw",
        )
        self.assertTrue(res.applied)
        self.assertEqual(res.removed, 2)
        self.assertEqual(res.added, 1)
        # Rule 4 deleted before rule 2; SSH [1] and manual [3] never touched!
        deletes = [c for c in calls if "delete" in c]
        self.assertEqual(
            deletes,
            [
                ["/usr/sbin/ufw", "--force", "delete", "4"],
                ["/usr/sbin/ufw", "--force", "delete", "2"],
            ],
        )
        adds = [c for c in calls if "allow" in c]
        self.assertEqual(
            adds,
            [
                [
                    "/usr/sbin/ufw",
                    "allow",
                    "from",
                    "198.51.100.0/24",
                    "to",
                    "any",
                    "port",
                    "4001:4100",
                    "proto",
                    "tcp",
                    "comment",
                    "relayd-allow",
                ]
            ],
        )


class BackupRestoreCliTests(unittest.TestCase):
    def test_backup_and_restore_roundtrip(self):
        with TemporaryDirectory() as src_dir, TemporaryDirectory() as dst_dir:
            src = Path(src_dir)
            dst = Path(dst_dir)
            archive = src / "backup.tar.gz"
            (src / "state.json").write_text(json.dumps({"slots": [], "settings": {}}))
            (src / "nodes.json").write_text(json.dumps({"nodes": []}))
            (src / "credentials.json").write_text(
                json.dumps({"username": "alice", "secrets": {"4001": {"password": "pw"}}})
            )

            rc = cli_main(["backup", "--root", str(src), "--file", str(archive)])
            self.assertEqual(rc, 0)
            self.assertTrue(archive.is_file())
            mode = stat.S_IMODE(os.stat(archive).st_mode)
            self.assertEqual(mode, 0o600)

            rc2 = cli_main(["restore", str(archive), "--root", str(dst)])
            self.assertEqual(rc2, 0)
            restored = json.loads((dst / "credentials.json").read_text())
            self.assertEqual(restored["username"], "alice")
            self.assertEqual(restored["secrets"]["4001"]["password"], "pw")


if __name__ == "__main__":
    unittest.main()
