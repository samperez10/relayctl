"""Wire helpers: a SOCKS5 dialler and a tiny HTTP client over it.

Both the front and the prober need the same two operations — open a stream
through the engine, and speak just enough HTTP to read a status line — so they
live here instead of being duplicated.

There is no third-party HTTP stack on purpose: the droplet ships ``python3``
and nothing else.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import ssl
import struct
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import VERSION
from .errors import ProbeError, ProxyError, SocksError

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
MAX_HEADER = 32 * 1024
_SSL_CONTEXT = None


def _default_ssl_context():
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT

REPLIES = {
    1: "general SOCKS failure",
    2: "connection not allowed",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "ttl expired",
    7: "command not supported",
    8: "address type not supported",
}


def _address(host):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna") if not host.isascii() else host.encode()
        if len(raw) > 255:
            raise SocksError("host name is too long for SOCKS5") from None
        return b"\x03" + bytes([len(raw)]) + raw
    if address.version == 4:
        return b"\x01" + address.packed
    return b"\x04" + address.packed


async def socks_connect(socks_port, host, port, *, timeout=8.0, proxy_host="127.0.0.1"):
    """Open a TCP stream to ``host:port`` through the engine's SOCKS inbound."""
    writer = None
    try:
        async with asyncio.timeout(timeout):
            try:
                reader, writer = await asyncio.open_connection(proxy_host, socks_port)
            except OSError as exc:
                raise SocksError(f"engine port {socks_port} is unreachable: {exc}") from None
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            greeting = await reader.readexactly(2)
            if greeting != b"\x05\x00":
                raise SocksError("engine refused the SOCKS5 greeting")
            writer.write(b"\x05\x01\x00" + _address(host) + struct.pack("!H", port))
            await writer.drain()
            head = await reader.readexactly(4)
            if head[0] != 5:
                raise SocksError("engine sent a malformed SOCKS5 reply")
            if head[1] != 0:
                raise SocksError(REPLIES.get(head[1], f"SOCKS5 error {head[1]}"))
            if head[3] == 1:
                await reader.readexactly(4)
            elif head[3] == 4:
                await reader.readexactly(16)
            elif head[3] == 3:
                length = (await reader.readexactly(1))[0]
                await reader.readexactly(length)
            else:
                raise SocksError(f"engine replied with address type {head[3]}")
            await reader.readexactly(2)
            return reader, writer
    except asyncio.TimeoutError:
        if writer is not None:
            writer.close()
        raise SocksError(f"engine port {socks_port} timed out after {timeout}s") from None
    except BaseException:
        if writer is not None:
            writer.close()
        raise


@dataclass(slots=True)
class Response:
    status: int
    headers: dict
    body: bytes
    elapsed_ms: int = 0

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")


def split_url(url):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ProbeError(f"only http(s) targets are supported, not {parts.scheme!r}")
    host = parts.hostname or ""
    if not host:
        raise ProbeError(f"target has no host: {url}")
    tls = parts.scheme == "https"
    port = parts.port or (443 if tls else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, port, path, tls


async def _read_body(reader, headers, *, cap, timeout):
    if "content-length" in headers:
        try:
            length = int(headers["content-length"])
        except ValueError:
            length = 0
        wanted = max(0, min(length, cap))
        chunks, got = [], 0
        while got < wanted:
            piece = await asyncio.wait_for(reader.read(wanted - got), timeout)
            if not piece:
                break
            chunks.append(piece)
            got += len(piece)
        return b"".join(chunks)
    if "chunked" in headers.get("transfer-encoding", ""):
        return await _read_chunked(reader, cap=cap, timeout=timeout)
    chunks, total = [], 0
    while total < cap:
        piece = await asyncio.wait_for(reader.read(min(65536, cap - total)), timeout)
        if not piece:
            break
        chunks.append(piece)
        total += len(piece)
    return b"".join(chunks)


async def _read_chunked(reader, *, cap, timeout):
    chunks, total = [], 0
    while total < cap:
        line = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout)
        try:
            size = int(line.split(b";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        remaining = cap - total
        wanted = min(size, remaining)
        piece = await asyncio.wait_for(reader.readexactly(wanted), timeout)
        chunks.append(piece)
        total += len(piece)
        if wanted < size:
            break
        await asyncio.wait_for(reader.readexactly(2), timeout)
    return b"".join(chunks)


async def _exchange(reader, writer, *, host, port, path, tls, timeout, cap, via_connect=False):
    started = time.monotonic()
    try:
        async with asyncio.timeout(timeout):
            if tls:
                context = _default_ssl_context()
                try:
                    await writer.start_tls(
                        context, server_hostname=host, ssl_handshake_timeout=timeout
                    )
                except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
                    raise ProbeError(f"TLS to {host} failed: {exc}") from None
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n"
                f"X-Relay: {VERSION}\r\n"
                "\r\n"
            )
            writer.write(request.encode("latin-1"))
            await writer.drain()
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except asyncio.IncompleteReadError:
                raise ProbeError(f"{host} closed before sending a response") from None
            except asyncio.LimitOverrunError:
                raise ProbeError(f"{host} sent an oversized response header") from None
            if len(head) > MAX_HEADER:
                raise ProbeError(f"{host} sent an oversized response header")
            status_line, _, header_blob = head.partition(b"\r\n")
            pieces = status_line.split()
            if len(pieces) < 2 or not pieces[1].isdigit():
                raise ProbeError(f"{host} sent a malformed status line")
            status = int(pieces[1])
            headers = {}
            for line in header_blob.split(b"\r\n"):
                if not line:
                    continue
                name, _, value = line.partition(b":")
                headers[name.strip().lower().decode("latin-1", "replace")] = value.strip().decode(
                    "latin-1", "replace"
                )
            body = b"" if status in (204, 304) else await _read_body(
                reader, headers, cap=cap, timeout=timeout
            )
            return Response(
                status=status,
                headers=headers,
                body=body,
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
    except asyncio.TimeoutError:
        raise ProbeError(f"{host} timed out after {timeout}s") from None


async def fetch_direct(url, *, timeout=6.0, cap=4096):
    """Direct (non-proxied) HTTP GET used as a droplet-network canary."""
    host, port, path, tls = split_url(url)
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError) as exc:
        raise ProbeError(f"direct canary to {host} failed: {exc}") from None
    try:
        return await _exchange(
            reader, writer, host=host, port=port, path=path, tls=tls, timeout=timeout, cap=cap
        )
    finally:
        writer.close()


async def fetch_via_socks(socks_port, url, *, timeout=10.0, cap=65536):
    host, port, path, tls = split_url(url)
    reader, writer = await socks_connect(socks_port, host, port, timeout=timeout)
    try:
        return await _exchange(
            reader, writer, host=host, port=port, path=path, tls=tls, timeout=timeout, cap=cap
        )
    finally:
        writer.close()


async def fetch_via_proxy(
    proxy_port, url, *, user="", password="", timeout=12.0, cap=65536, proxy_host="127.0.0.1"
):
    """HTTP GET through an authenticated CONNECT proxy."""
    host, port, path, tls = split_url(url)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port), timeout
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise ProxyError(f"proxy port {proxy_port} is unreachable: {exc}") from None
    try:
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        writer.write(
            (
                f"CONNECT {host}:{port} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                f"Proxy-Authorization: Basic {token}\r\n"
                "\r\n"
            ).encode("latin-1")
        )
        await writer.drain()
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            raise ProxyError("proxy closed before answering CONNECT") from None
        pieces = head.split(b"\r\n")[0].split()
        if len(pieces) < 2 or not pieces[1].isdigit():
            raise ProxyError("proxy sent a malformed CONNECT response")
        status = int(pieces[1])
        if status != 200:
            raise ProxyError(f"proxy refused CONNECT with HTTP {status}")
        return await _exchange(
            reader, writer, host=host, port=port, path=path, tls=tls, timeout=timeout, cap=cap
        )
    finally:
        writer.close()
