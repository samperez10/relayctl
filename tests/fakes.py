"""A minimal SOCKS5 server and CONNECT proxy for the tests.

They always relay to the local origin server, whatever target the client asks
for, which is exactly what is needed to prove the client side: greeting, auth,
request framing and the byte pump.
"""
from __future__ import annotations

import asyncio
from contextlib import suppress
import ipaddress


async def origin(reader, writer):
    """One-page HTTP origin: 200 with a fixed body."""
    try:
        await reader.readuntil(b"\r\n\r\n")
        body = b"hello through the tunnel"
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        await writer.drain()
    except (asyncio.IncompleteReadError, OSError):
        pass
    finally:
        with suppress(Exception):
            writer.close()


class Origin:
    def __init__(self):
        self.server = None
        self.port = 0

    async def start(self):
        self.server = await asyncio.start_server(origin, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        self.server.close()
        with suppress(Exception):
            await self.server.wait_closed()


async def _pump(a_reader, a_writer, b_reader, b_writer):
    async def pipe(source, sink):
        while True:
            data = await source.read(65536)
            if not data:
                with suppress(Exception):
                    if sink.can_write_eof():
                        sink.write_eof()
                return
            sink.write(data)
            await sink.drain()

    tasks = [
        asyncio.create_task(pipe(a_reader, b_writer)),
        asyncio.create_task(pipe(b_reader, a_writer)),
    ]
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if pending and not any(t.cancelled() or t.exception() is not None for t in done):
            await asyncio.wait(pending, timeout=5.0)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class FakeSocks:
    """Speaks just enough SOCKS5 to be dialled by :func:`relayd.net.socks_connect`."""

    def __init__(self, target_port):
        self.target_port = target_port
        self.server = None
        self.port = 0
        self.requests = []

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        self.server.close()
        with suppress(Exception):
            await self.server.wait_closed()

    async def _handle(self, reader, writer):
        upstream = None
        try:
            head = await asyncio.wait_for(reader.readexactly(2), 5)
            if head != b"\x05\x01":
                return
            await reader.readexactly(1)
            writer.write(b"\x05\x00")
            await writer.drain()
            version, command, _reserved, address_type = await asyncio.wait_for(
                reader.readexactly(4), 5
            )
            if version != 5 or command != 1:
                return
            if address_type == 1:
                host = ".".join(str(byte) for byte in await reader.readexactly(4))
            elif address_type == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode()
            else:
                host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
            port = int.from_bytes(await reader.readexactly(2), "big")
            self.requests.append((host, port))
            up_reader, up_writer = await asyncio.open_connection(
                "127.0.0.1", self.target_port
            )
            upstream = up_writer
            writer.write(b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00\x00")
            await writer.drain()
            await _pump(reader, writer, up_reader, up_writer)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            pass
        finally:
            if upstream is not None:
                with suppress(Exception):
                    upstream.close()
            with suppress(Exception):
                writer.close()


class FakeProxy:
    """An authenticated HTTP CONNECT proxy in front of the origin."""

    def __init__(self, target_port, *, user="relayd", password="secret"):
        self.target_port = target_port
        self.user = user
        self.password = password
        self.server = None
        self.port = 0
        self.requests = []

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        self.server.close()
        with suppress(Exception):
            await self.server.wait_closed()

    async def _handle(self, reader, writer):
        upstream = None
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            lines = head.split(b"\r\n")
            target = lines[0].split()[1].decode()
            self.requests.append(target)
            authorized = False
            for line in lines[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() != b"proxy-authorization":
                    continue
                scheme, _, token = value.strip().partition(b" ")
                import base64

                authorized = (
                    scheme.lower() == b"basic"
                    and base64.b64decode(token) == f"{self.user}:{self.password}".encode()
                )
            if not authorized:
                writer.write(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b'Proxy-Authenticate: Basic realm="test"\r\n'
                    b"Content-Length: 0\r\n\r\n"
                )
                await writer.drain()
                return
            up_reader, up_writer = await asyncio.open_connection(
                "127.0.0.1", self.target_port
            )
            upstream = up_writer
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await _pump(reader, writer, up_reader, up_writer)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            pass
        finally:
            if upstream is not None:
                with suppress(Exception):
                    upstream.close()
            with suppress(Exception):
                writer.close()
