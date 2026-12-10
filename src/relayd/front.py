"""Public listeners: HTTP CONNECT with one credential, one route per port.

The front is the only thing exposed to the network. It knows nothing about
VLESS or Shadowsocks: it authenticates, opens a stream to the engine's SOCKS
port for that slot, and pumps bytes. Adding a port is a new listener; changing
an upstream never touches it.

Backpressure is bounded on purpose: the write buffer is capped so a slow client
cannot make the daemon hold megabytes, and reads are chunked at 64 KiB.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
from dataclasses import dataclass
from functools import partial
from urllib.parse import urlsplit

from .errors import FrontError, SocksError
from .net import socks_connect

CHUNK = 65536


@dataclass(slots=True)
class Limits:
    global_cap: int = 400
    per_slot_cap: int = 8
    dial: float = 6.0
    header: float = 8.0
    idle: float = 300.0
    max_header: int = 16384
    high_water: int = 262144
    retries: int = 1


class Credential:
    """One global Basic credential for every public port."""

    def __init__(self, user="", password=""):
        self.user = user or ""
        self.password = password or ""
        self._expected = f"{self.user}:{self.password}".encode()

    @property
    def enabled(self):
        return bool(self.password)

    def accepts(self, head):
        if not self.enabled:
            return True
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() != b"proxy-authorization":
                continue
            scheme, _, token = value.strip().partition(b" ")
            if scheme.lower() != b"basic":
                return False
            try:
                supplied = base64.b64decode(token.strip(), validate=False)
            except ValueError:
                return False
            return hmac.compare_digest(supplied, self._expected)
        return False


class Front:
    """Listener manager and tunnel pump."""

    def __init__(self, credential, limits=None, on_tunnel=None):
        self.credential = credential
        self.limits = limits or Limits()
        self.on_tunnel = on_tunnel
        self._servers = {}
        self._routes = {}
        self._gates = {}
        self._global = asyncio.Semaphore(self.limits.global_cap)
        self._tunnels = 0
        self.failed = {}

    # -- lifecycle ----------------------------------------------------------

    @property
    def routes(self):
        return dict(self._routes)

    @property
    def tunnels(self):
        return self._tunnels

    @property
    def ports(self):
        return sorted(port for _, port in self._routes)

    async def bind(self, host, port, socks_port):
        key = (str(host), int(port))
        if key in self._servers:
            raise FrontError(f"{key[0]}:{key[1]} is already bound")
        try:
            server = await asyncio.start_server(
                partial(self._handle, key), key[0], key[1], limit=65536, backlog=256
            )
        except OSError as exc:
            raise FrontError(f"could not bind {key[0]}:{key[1]}: {exc}") from None
        self._servers[key] = server
        self._routes[key] = int(socks_port)
        self._gates[key] = asyncio.Semaphore(self.limits.per_slot_cap)
        self.failed.pop(key, None)
        return server

    async def unbind(self, host, port):
        key = (str(host), int(port))
        server = self._servers.pop(key, None)
        self._routes.pop(key, None)
        self._gates.pop(key, None)
        if server is None:
            return False
        server.close()
        with contextlib.suppress(Exception):
            await server.wait_closed()
        return True

    async def rebind(self, routes):
        """Make the live listeners match ``routes`` exactly."""
        wanted = {(str(host), int(port)): int(socks) for (host, port), socks in routes.items()}
        for key in list(self._servers):
            if key not in wanted:
                await self.unbind(*key)
        self.failed = {}
        for key, socks in wanted.items():
            if key in self._servers:
                self._routes[key] = socks
                continue
            try:
                await self.bind(key[0], key[1], socks)
            except FrontError as exc:
                # One occupied port must not cost the other 99 their listener.
                self.failed[key] = str(exc)
        # Drop routes that have no listener (a failed bind must not be dialled).
        for key in list(self._routes):
            if key not in self._servers:
                self._routes.pop(key, None)

    async def stop_accepting(self):
        for key in list(self._servers):
            await self.unbind(*key)

    @property
    def bound(self):
        return set(self._servers)

    async def drain(self, grace=None):
        grace = self.limits.dial if grace is None else grace
        await self.stop_accepting()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, grace)
        while self._tunnels and loop.time() < deadline:
            await asyncio.sleep(0.05)

    async def stop(self):
        await self.stop_accepting()

    # -- one connection -----------------------------------------------------

    async def _handle(self, key, reader, writer):
        self._tunnels += 1
        try:
            await self._serve(key, reader, writer)
        finally:
            self._tunnels -= 1
            with contextlib.suppress(Exception):
                writer.close()

    async def _serve(self, key, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.limits.header)
        except asyncio.LimitOverrunError:
            await self._respond(writer, b"431 Request Header Fields Too Large")
            return
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            return
        if len(head) > self.limits.max_header:
            await self._respond(writer, b"431 Request Header Fields Too Large")
            return
        if not self.credential.accepts(head):
            await self._respond(
                writer,
                b"407 Proxy Authentication Required",
                extra=b'Proxy-Authenticate: Basic realm="relayd"\r\n',
            )
            return

        first, _, rest = head.partition(b"\r\n")
        parts = first.decode("latin-1").split()
        if len(parts) < 2:
            await self._respond(writer, b"400 Bad Request")
            return
        method, target = parts[0].upper(), parts[1]
        tunnel = method == "CONNECT"
        if tunnel:
            host, _, port_text = target.rpartition(":")
            try:
                port = int(port_text)
            except ValueError:
                await self._respond(writer, b"400 Bad Request")
                return
            request = b""
        else:
            if not target.lower().startswith("http://"):
                await self._respond(writer, b"405 Method Not Allowed")
                return
            parsed = urlsplit(target)
            host = parsed.hostname or ""
            port = parsed.port or 80
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            request = f"{method} {path} HTTP/1.1\r\n".encode("latin-1") + rest
        if not host or not 0 < port < 65536:
            await self._respond(writer, b"400 Bad Request")
            return

        socks_port = self._routes.get(key)
        if socks_port is None:
            await self._respond(writer, b"502 Bad Gateway", extra=b"X-Relay: no-upstream\r\n")
            return

        gate = self._gates.get(key)
        try:
            async with self._global:
                if gate is None:
                    upstream = await self._dial(socks_port, host, port)
                else:
                    async with gate:
                        upstream = await self._dial(socks_port, host, port)
        except (FrontError, OSError, asyncio.TimeoutError):
            await self._respond(writer, b"502 Bad Gateway")
            return

        up_reader, up_writer = upstream
        try:
            self._tune(writer)
            self._tune(up_writer)
            if tunnel:
                await self._respond(writer, b"200 Connection Established")
            elif request:
                up_writer.write(request)
                await up_writer.drain()
            if self.on_tunnel is not None:
                with contextlib.suppress(Exception):
                    self.on_tunnel(key[1], writer.get_extra_info("peername"), host, port)
            await self._pump(reader, writer, up_reader, up_writer)
        finally:
            with contextlib.suppress(Exception):
                up_writer.close()

    async def _dial(self, socks_port, host, port):
        attempts = max(1, self.limits.retries + 1)
        last = None
        for attempt in range(attempts):
            try:
                return await socks_connect(
                    socks_port, host, port, timeout=self.limits.dial
                )
            except (OSError, asyncio.TimeoutError, FrontError, SocksError) as exc:
                last = exc
                if attempt + 1 < attempts:
                    await asyncio.sleep(0.25)
        raise FrontError(f"no upstream through engine port {socks_port}: {last}") from last

    async def _pump(self, client_reader, client_writer, up_reader, up_writer):
        idle = self.limits.idle

        async def pipe(source, sink):
            while True:
                data = await asyncio.wait_for(source.read(CHUNK), idle)
                if not data:
                    return
                sink.write(data)
                await asyncio.wait_for(sink.drain(), idle)

        tasks = [
            asyncio.ensure_future(pipe(client_reader, up_writer)),
            asyncio.ensure_future(pipe(up_reader, client_writer)),
        ]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def _tune(self, writer):
        with contextlib.suppress(Exception):
            import socket

            transport = writer.transport
            transport.set_write_buffer_limits(high=self.limits.high_water)
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    @staticmethod
    async def _respond(writer, status, extra=b""):
        with contextlib.suppress(Exception):
            writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n" + extra + b"\r\n")
            await writer.drain()
