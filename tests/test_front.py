import asyncio
import base64
import socket
import unittest

import support  # noqa: F401
import fakes

from relayd.front import Credential, Front, Limits


def free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


class CredentialTests(unittest.TestCase):
    def test_no_password_accepts_everything(self):
        self.assertTrue(Credential().accepts(b"CONNECT a:1 HTTP/1.1\r\n\r\n"))

    def test_requires_basic_auth(self):
        credential = Credential("keycash", "secret")
        self.assertFalse(credential.accepts(b"CONNECT a:1 HTTP/1.1\r\n\r\n"))
        good = base64.b64encode(b"keycash:secret").decode()
        self.assertTrue(
            credential.accepts(
                f"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic {good}\r\n\r\n".encode()
            )
        )
        wrong = base64.b64encode(b"keycash:nope").decode()
        self.assertFalse(
            credential.accepts(
                f"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic {wrong}\r\n\r\n".encode()
            )
        )


class FrontTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.origin = await fakes.Origin().start()
        self.socks = await fakes.FakeSocks(self.origin.port).start()
        self.limits = Limits(dial=4.0, header=4.0, idle=5.0)
        self.front = Front(Credential("keycash", "secret"), self.limits)
        self.port = free_port()
        await self.front.bind("127.0.0.1", self.port, self.socks.port)
        self.addAsyncCleanup(self._cleanup)

    async def _cleanup(self):
        await self.front.stop()
        await self.socks.stop()
        await self.origin.stop()

    @property
    def auth(self):
        return base64.b64encode(b"keycash:secret").decode()

    async def _open(self, head, port=None):
        reader, writer = await asyncio.open_connection("127.0.0.1", port or self.port)
        writer.write(head)
        await writer.drain()
        return reader, writer

    async def test_missing_credentials_are_challenged(self):
        reader, writer = await self._open(b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"407", line)
        writer.close()
        self.assertEqual(self.socks.requests, [])

    async def test_wrong_credentials_are_challenged(self):
        token = base64.b64encode(b"keycash:wrong").decode()
        reader, writer = await self._open(
            f"CONNECT example.com:80 HTTP/1.1\r\nProxy-Authorization: Basic {token}\r\n\r\n".encode()
        )
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"407", line)
        writer.close()

    async def test_connect_tunnels_bytes(self):
        head = (
            "CONNECT example.com:80 HTTP/1.1\r\n"
            "Host: example.com\r\n"
            f"Proxy-Authorization: Basic {self.auth}\r\n\r\n"
        ).encode()
        reader, writer = await self._open(head)
        status = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"200", status)
        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
        writer.write(b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await writer.drain()
        body = await asyncio.wait_for(reader.read(), 5)
        self.assertIn(b"hello through the tunnel", body)
        writer.close()
        self.assertEqual(self.socks.requests, [("example.com", 80)])

    async def test_absolute_form_request_is_forwarded(self):
        head = (
            "GET http://example.com/page HTTP/1.1\r\n"
            "Host: example.com\r\n"
            f"Proxy-Authorization: Basic {self.auth}\r\n\r\n"
        ).encode()
        reader, writer = await self._open(head)
        body = await asyncio.wait_for(reader.read(), 5)
        self.assertIn(b"200 OK", body)
        self.assertIn(b"hello", body)
        writer.close()

    async def test_bad_method_is_refused(self):
        reader, writer = await self._open(
            f"POST ftp://x/ HTTP/1.1\r\nProxy-Authorization: Basic {self.auth}\r\n\r\n".encode()
        )
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"405", line)
        writer.close()

    async def test_dial_failure_reports_502(self):
        dead = free_port()
        await self.front.bind("127.0.0.1", dead, 1)
        head = (
            "CONNECT example.com:80 HTTP/1.1\r\n"
            f"Proxy-Authorization: Basic {self.auth}\r\n\r\n"
        ).encode()
        reader, writer = await self._open(head, port=dead)
        line = await asyncio.wait_for(reader.readline(), 10)
        self.assertIn(b"502", line)
        writer.close()

    async def test_drain_stops_accepting(self):
        self.assertEqual(self.front.tunnels, 0)
        await self.front.drain(0.2)
        with self.assertRaises(OSError):
            await asyncio.open_connection("127.0.0.1", self.port)

    async def test_rebind_reconciles_listeners(self):
        other = free_port()
        await self.front.rebind({("127.0.0.1", other): self.socks.port})
        self.assertEqual(self.front.ports, [other])
        with self.assertRaises(OSError):
            await asyncio.open_connection("127.0.0.1", self.port)
        reader, writer = await asyncio.open_connection("127.0.0.1", other)
        writer.close()
        self.assertEqual(self.front.routes, {("127.0.0.1", other): self.socks.port})

    async def test_one_occupied_port_does_not_stop_the_others(self):
        import socket as socket_module

        blocker = socket_module.socket()
        blocker.setsockopt(socket_module.SOL_SOCKET, socket_module.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        taken = blocker.getsockname()[1]
        self.addCleanup(blocker.close)
        free = free_port()
        await self.front.rebind(
            {("127.0.0.1", taken): self.socks.port, ("127.0.0.1", free): self.socks.port}
        )
        self.assertIn(("127.0.0.1", taken), self.front.failed)
        self.assertIn(("127.0.0.1", free), self.front.bound)
        self.assertEqual(self.front.ports, [free])

    async def test_duplicate_bind_is_refused(self):
        from relayd.errors import FrontError

        with self.assertRaises(FrontError):
            await self.front.bind("127.0.0.1", self.port, self.socks.port)


if __name__ == "__main__":
    unittest.main()
