import unittest

import support  # noqa: F401
import fakes

from relayd.errors import ProxyError, SocksError
from relayd.net import fetch_via_proxy, fetch_via_socks, split_url, socks_connect


class UrlTests(unittest.TestCase):
    def test_split_url(self):
        self.assertEqual(
            split_url("https://example.com/login?next=1"),
            ("example.com", 443, "/login?next=1", True),
        )
        self.assertEqual(
            split_url("http://example.com:8080/path"),
            ("example.com", 8080, "/path", False),
        )

    def test_split_url_rejects_other_schemes(self):
        from relayd.errors import ProbeError

        with self.assertRaises(ProbeError):
            split_url("ftp://example.com")


class SocksTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.origin = await fakes.Origin().start()
        self.socks = await fakes.FakeSocks(self.origin.port).start()
        self.addAsyncCleanup(self.socks.stop)
        self.addAsyncCleanup(self.origin.stop)

    async def test_fetch_through_socks(self):
        response = await fetch_via_socks(self.socks.port, "http://example.com/x", timeout=5)
        self.assertEqual(response.status, 200)
        self.assertIn(b"hello through the tunnel", response.body)
        self.assertEqual(self.socks.requests, [("example.com", 80)])
        self.assertGreaterEqual(response.elapsed_ms, 0)

    async def test_unreachable_engine_port(self):
        with self.assertRaises(SocksError):
            await socks_connect(1, "example.com", 80, timeout=1)

    async def test_target_is_forwarded_verbatim(self):
        await fetch_via_socks(self.socks.port, "http://target.example:8080/a?b=c", timeout=5)
        self.assertEqual(self.socks.requests, [("target.example", 8080)])


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.origin = await fakes.Origin().start()
        self.proxy = await fakes.FakeProxy(self.origin.port).start()
        self.addAsyncCleanup(self.proxy.stop)
        self.addAsyncCleanup(self.origin.stop)

    async def test_authenticated_connect(self):
        response = await fetch_via_proxy(
            self.proxy.port,
            "http://example.com/page",
            user="relayd",
            password="secret",
            timeout=5,
        )
        self.assertEqual(response.status, 200)
        self.assertIn(b"hello", response.body)
        self.assertEqual(self.proxy.requests, ["example.com:80"])

    async def test_wrong_password_is_refused(self):
        with self.assertRaises(ProxyError):
            await fetch_via_proxy(
                self.proxy.port,
                "http://example.com/",
                user="relayd",
                password="wrong",
                timeout=5,
            )


if __name__ == "__main__":
    unittest.main()
