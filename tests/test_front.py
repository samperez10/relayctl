import asyncio
import base64
import socket
import unittest

import support  # noqa: F401
import fakes

from relayd.errors import FrontError
from relayd.front import Credential, Front, Limits


def free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def basic(user, password):
    return base64.b64encode(f"{user}:{password}".encode()).decode()


class CredentialTests(unittest.TestCase):
    def test_no_secret_refuses_everything(self):
        """Never an open relay: an unset secret accepts nothing."""
        self.assertFalse(Credential("relayd").accepts(b"CONNECT a:1 HTTP/1.1\r\n\r\n"))
        self.assertFalse(Credential("relayd").enabled)

    def test_anonymous_is_for_loopback_development_only(self):
        self.assertTrue(Credential(anonymous=True).accepts(b"CONNECT a:1 HTTP/1.1\r\n\r\n"))

    def test_needs_the_right_user_and_secret(self):
        credential = Credential("relayd", ["s3cret"])
        good = basic("relayd", "s3cret")
        self.assertTrue(
            credential.accepts(
                f"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic {good}\r\n\r\n".encode()
            )
        )
        wrong_secret = basic("relayd", "nope")
        self.assertFalse(
            credential.accepts(
                f"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic {wrong_secret}\r\n\r\n".encode()
            )
        )
        wrong_user = basic("someone", "s3cret")
        self.assertFalse(
            credential.accepts(
                f"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic {wrong_user}\r\n\r\n".encode()
            )
        )

    def test_any_accepted_secret_works(self):
        """Current plus previous (rotation grace) plus legacy are all valid."""
        credential = Credential("relayd", ["new", "old", "legacy"])
        for secret in ("new", "old", "legacy"):
            token = basic("relayd", secret)
            self.assertTrue(
                credential.accepts(
                    f"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic {token}\r\n\r\n".encode()
                )
            )

    def test_missing_header_and_other_schemes_are_refused(self):
        credential = Credential("relayd", ["s3cret"])
        self.assertFalse(credential.accepts(b"CONNECT a:1 HTTP/1.1\r\n\r\n"))
        self.assertFalse(
            credential.accepts(b"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Bearer abc\r\n\r\n")
        )
        self.assertFalse(
            credential.accepts(b"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic !!!\r\n\r\n")
        )


class FrontTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.origin = await fakes.Origin().start()
        self.socks = await fakes.FakeSocks(self.origin.port).start()
        self.limits = Limits(dial=4.0, header=4.0, idle=5.0)
        self.front = Front(self.limits)
        self.credential = Credential("relayd", ["secret"])
        self.port = free_port()
        await self.front.bind("127.0.0.1", self.port, self.socks.port, self.credential)
        self.addAsyncCleanup(self._cleanup)

    async def _cleanup(self):
        await self.front.stop()
        await self.socks.stop()
        await self.origin.stop()

    @property
    def auth(self):
        return basic("relayd", "secret")

    async def _open(self, head, port=None):
        reader, writer = await asyncio.open_connection("127.0.0.1", port or self.port)
        writer.write(head)
        await writer.drain()
        return reader, writer

    def connect_head(self, host="example.com", port=80, token=None):
        token = self.auth if token is None else token
        return (
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Proxy-Authorization: Basic {token}\r\n\r\n"
        ).encode()

    async def test_public_bind_without_a_credential_is_refused(self):
        with self.assertRaises(FrontError) as caught:
            await self.front.bind("0.0.0.0", free_port(), self.socks.port)
        self.assertIn("without a credential", str(caught.exception))

    async def test_loopback_bind_without_a_credential_is_a_dev_bind(self):
        port = free_port()
        await self.front.bind("127.0.0.1", port, self.socks.port)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"200", line)
        writer.close()

    async def test_missing_credentials_are_challenged(self):
        reader, writer = await self._open(b"CONNECT example.com:80 HTTP/1.1\r\n\r\n")
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"407", line)
        writer.close()
        self.assertEqual(self.socks.requests, [])
        self.assertEqual(self.front.rejected, 1)

    async def test_wrong_credentials_are_challenged(self):
        reader, writer = await self._open(
            self.connect_head(token=basic("relayd", "wrong"))
        )
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"407", line)
        writer.close()

    async def test_connect_tunnels_bytes(self):
        reader, writer = await self._open(self.connect_head())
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
        await self.front.bind("127.0.0.1", dead, 1, self.credential)
        reader, writer = await self._open(self.connect_head(), port=dead)
        line = await asyncio.wait_for(reader.readline(), 10)
        self.assertIn(b"502", line)
        writer.close()

    async def test_drain_stops_accepting(self):
        await self.front.drain(0.2)
        with self.assertRaises(OSError):
            await asyncio.open_connection("127.0.0.1", self.port)

    async def test_rebind_reconciles_listeners(self):
        other = free_port()
        await self.front.rebind({("127.0.0.1", other): (self.socks.port, self.credential)})
        self.assertEqual(self.front.ports, [other])
        with self.assertRaises(OSError):
            await asyncio.open_connection("127.0.0.1", self.port)
        self.assertEqual(
            self.front.routes, {("127.0.0.1", other): self.socks.port}
        )

    async def test_duplicate_bind_is_refused(self):
        with self.assertRaises(FrontError):
            await self.front.bind("127.0.0.1", self.port, self.socks.port, self.credential)

    async def test_one_occupied_port_does_not_stop_the_others(self):
        blocker = socket.socket()
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        taken = blocker.getsockname()[1]
        self.addCleanup(blocker.close)
        free = free_port()
        await self.front.rebind(
            {
                ("127.0.0.1", taken): (self.socks.port, self.credential),
                ("127.0.0.1", free): (self.socks.port, self.credential),
            }
        )
        self.assertIn(("127.0.0.1", taken), self.front.failed)
        self.assertIn(("127.0.0.1", free), self.front.bound)
        self.assertEqual(self.front.ports, [free])

    async def test_each_port_only_accepts_its_own_secret(self):
        other_port = free_port()
        other = Credential("relayd", ["other-secret"])
        await self.front.bind("127.0.0.1", other_port, self.socks.port, other)

        reader, writer = await self._open(self.connect_head(), port=other_port)
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"407", line)
        writer.close()

        reader, writer = await self._open(
            self.connect_head(token=basic("relayd", "other-secret")), port=other_port
        )
        line = await asyncio.wait_for(reader.readline(), 3)
        self.assertIn(b"200", line)
        writer.close()

    async def test_rotation_is_hot_and_keeps_the_listener(self):
        self.front.set_credential(
            "127.0.0.1", self.port, Credential("relayd", ["fresh", "secret"])
        )
        # Old secret still works during the grace window...
        reader, writer = await self._open(self.connect_head())
        self.assertIn(b"200", await asyncio.wait_for(reader.readline(), 3))
        writer.close()
        # ...and the new one works immediately, without rebinding.
        reader, writer = await self._open(
            self.connect_head(token=basic("relayd", "fresh"))
        )
        self.assertIn(b"200", await asyncio.wait_for(reader.readline(), 3))
        writer.close()
        self.assertIn(("127.0.0.1", self.port), self.front.bound)

    async def test_credential_cannot_be_removed_from_a_bound_port(self):
        with self.assertRaises(FrontError):
            self.front.set_credential("127.0.0.1", self.port, None)
        with self.assertRaises(FrontError):
            self.front.set_credential("127.0.0.1", self.port, Credential("relayd"))

    async def test_repeated_failures_stop_being_answered(self):
        self.front.limits.auth_fail_limit = 3
        replies = []
        for _ in range(3):
            reader, writer = await self._open(
                self.connect_head(token=basic("relayd", "guess"))
            )
            replies.append(await asyncio.wait_for(reader.read(200), 3))
            writer.close()
        # The first two are answered with a challenge...
        self.assertIn(b"407", replies[0])
        self.assertIn(b"407", replies[1])
        # ...the third burns the budget and is dropped with no response.
        self.assertEqual(replies[2], b"")
        reader, writer = await self._open(self.connect_head(token=basic("relayd", "guess")))
        self.assertEqual(await asyncio.wait_for(reader.read(200), 3), b"")
        writer.close()
        self.assertGreaterEqual(self.front.rejected, 3)

    async def test_per_port_tunnel_counter(self):
        self.assertEqual(self.front.tunnels_for(("127.0.0.1", self.port)), 0)
        reader, writer = await self._open(self.connect_head())
        await asyncio.wait_for(reader.readline(), 3)
        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
        self.assertEqual(self.front.tunnels_for(("127.0.0.1", self.port)), 1)
        self.assertEqual(self.front.tunnels, 1)
        writer.close()

    async def test_authenticated_reports_a_real_secret(self):
        self.assertTrue(self.front.authenticated())
        self.assertTrue(self.front.authenticated("127.0.0.1", self.port))
        anonymous = free_port()
        await self.front.bind("127.0.0.1", anonymous, self.socks.port)
        self.assertFalse(self.front.authenticated())
        self.assertFalse(self.front.authenticated("127.0.0.1", anonymous))


if __name__ == "__main__":
    unittest.main()
