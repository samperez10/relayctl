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
import ipaddress
import logging
import socket
import time
from dataclasses import dataclass
from functools import partial
from urllib.parse import urlsplit

from .errors import FrontError, SocksError
from .net import socks_connect

LOG = logging.getLogger("relayd")
CHUNK = 65536
MAX_TRACKED_PEERS = 4096
LOOPBACK = {"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"}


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
    auth_fail_limit: int = 30
    auth_fail_window: float = 60.0


class Credential:
    """The Basic credential for one public port.

    ``passwords`` holds every secret still acceptable on that port: the current
    one, the previous one while its rotation grace lasts, and the shared legacy
    password while a migration grace lasts. ``anonymous`` exists only for a
    loopback development bind and is refused on a public address.
    """

    __slots__ = ("user", "passwords", "expiring", "anonymous", "_prefix")

    def __init__(self, user="", passwords=(), anonymous=False, *, expiring=()):
        self.user = user or ""
        self.passwords = tuple(secret for secret in passwords if secret)
        self.expiring = tuple(
            (str(secret), float(until)) for secret, until in expiring if secret
        )
        self.anonymous = bool(anonymous)
        self._prefix = self.user.encode() + b":"

    @property
    def enabled(self):
        return self.anonymous or bool(self.passwords) or bool(self.expiring)

    def accepts(self, head, now=None):
        if self.anonymous:
            return True
        if not self.passwords and not self.expiring:
            return False
        supplied = self._token(head)
        if supplied is None:
            return False
        prefix = self._prefix
        for password in self.passwords:
            if hmac.compare_digest(supplied, prefix + password.encode()):
                return True
        if self.expiring:
            now = time.time() if now is None else now
            for password, until in self.expiring:
                if now < until and hmac.compare_digest(supplied, prefix + password.encode()):
                    return True
        return False

    @staticmethod
    def _token(head):
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() != b"proxy-authorization":
                continue
            scheme, _, token = value.strip().partition(b" ")
            if scheme.lower() != b"basic":
                return None
            try:
                return base64.b64decode(token.strip(), validate=False)
            except ValueError:
                return None
        return None


class Front:
    """Listener manager and tunnel pump."""

    kind = "python"

    def __init__(self, limits=None, on_tunnel=None):
        self.limits = limits or Limits()
        self.on_tunnel = on_tunnel
        self._servers = {}
        self._routes = {}
        self._creds = {}
        self._gates = {}
        self._global = asyncio.Semaphore(self.limits.global_cap)
        self._tunnels = 0
        self._port_tunnels = {}
        self._errors_502 = {}
        self._bytes_in = {}
        self._bytes_out = {}
        self._tasks = set()
        self._fails = {}
        self._reject_log = {}
        self._allow_enforced = False
        self._allow_nets = ()
        self.allowlist_blocked = 0
        self.rejected = 0
        self.failed = {}

    def set_allowlist(self, enforced, cidrs=()):
        """Update the live source-IP allowlist without touching open listeners."""
        nets = []
        for raw in cidrs or ():
            try:
                nets.append(ipaddress.ip_network(str(raw).strip(), strict=False))
            except ValueError as exc:
                raise FrontError(f"invalid allowlist CIDR {raw!r}: {exc}") from None
        self._allow_enforced = bool(enforced)
        self._allow_nets = tuple(nets)

    def _ip_allowed(self, peer):
        if not self._allow_enforced:
            return True
        raw_ip = peer[0] if peer else ""
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if addr.is_loopback:
            return True
        return any(addr in net for net in self._allow_nets)

    @property
    def pid(self):
        return None

    @property
    def running(self):
        return True

    # -- lifecycle ----------------------------------------------------------

    @property
    def routes(self):
        return dict(self._routes)

    @property
    def tunnels(self):
        return self._tunnels

    def tunnels_for(self, key):
        return self._port_tunnels.get(key, 0)

    def port_metrics(self):
        """Return cumulative per-public-port traffic, active tunnel, and 502 counters."""
        keys = set(self._routes) | set(self._bytes_in) | set(self._bytes_out) | set(self._errors_502)
        out = {}
        for key in keys:
            port = int(key[1])
            bucket = out.setdefault(
                port, {"bytes_in": 0, "bytes_out": 0, "tunnels": 0, "errors_502": 0}
            )
            bucket["bytes_in"] += int(self._bytes_in.get(key, 0))
            bucket["bytes_out"] += int(self._bytes_out.get(key, 0))
            bucket["tunnels"] += int(self._port_tunnels.get(key, 0))
            bucket["errors_502"] += int(self._errors_502.get(key, 0))
        return out

    @property
    def port_tunnels(self):
        return dict(self._port_tunnels)

    def credential_for(self, host, port):
        return self._creds.get((str(host), int(port)))

    def set_credential(self, host, port, credential):
        """Replace a listener's credential in place (hot rotation)."""
        key = (str(host), int(port))
        if key not in self._servers:
            raise FrontError(f"{key[0]}:{key[1]} is not bound")
        if credential is None or not credential.enabled:
            raise FrontError(
                f"refusing to leave {key[0]}:{key[1]} without a credential"
            )
        self._creds[key] = credential
        return credential

    def authenticated(self, host=None, port=None):
        if host is not None and port is not None:
            credential = self.credential_for(host, port)
            return bool(credential and credential.enabled and not credential.anonymous)
        return all(
            credential is not None and credential.enabled and not credential.anonymous
            for credential in self._creds.values()
        )

    @property
    def ports(self):
        return sorted(port for _, port in self._routes)

    async def bind(self, host, port, socks_port, credential=None):
        key = (str(host), int(port))
        if key in self._servers:
            raise FrontError(f"{key[0]}:{key[1]} is already bound")
        if key[0] not in LOOPBACK and (credential is None or not credential.enabled):
            # Never expose an open relay: a public listener without a secret is
            # a mistake, not a configuration.
            raise FrontError(
                f"refusing to bind {key[0]}:{key[1]} without a credential"
            )
        try:
            server = await asyncio.start_server(
                partial(self._handle, key), key[0], key[1], limit=65536, backlog=256
            )
        except OSError as exc:
            raise FrontError(f"could not bind {key[0]}:{key[1]}: {exc}") from None
        self._servers[key] = server
        self._routes[key] = int(socks_port)
        # A loopback listener without a secret is a development bind: it has to
        # be anonymous rather than "no credential", or nothing could ever use it.
        self._creds[key] = (
            credential
            if credential is not None
            else Credential(anonymous=key[0] in LOOPBACK)
        )
        self._gates[key] = asyncio.Semaphore(self.limits.per_slot_cap)
        self.failed.pop(key, None)
        return server

    async def unbind(self, host, port):
        key = (str(host), int(port))
        server = self._servers.pop(key, None)
        self._routes.pop(key, None)
        self._creds.pop(key, None)
        self._gates.pop(key, None)
        self._port_tunnels.pop(key, None)
        if server is None:
            return False
        server.close()
        with contextlib.suppress(Exception):
            await server.wait_closed()
        return True

    async def rebind(self, routes):
        """Make the live listeners match ``routes`` exactly.

        Each value is ``(socks_port, credential)``; a bare int is accepted for a
        loopback development bind, where no secret is required.
        """
        wanted = {}
        for (host, port), value in routes.items():
            key = (str(host), int(port))
            if isinstance(value, tuple):
                socks, credential = value
            else:
                socks, credential = value, None
            wanted[key] = (int(socks), credential)
        for key in list(self._servers):
            if key not in wanted:
                await self.unbind(*key)
        self.failed = {}
        for key, (socks, credential) in wanted.items():
            if key in self._servers:
                self._routes[key] = socks
                if credential is not None:
                    self._creds[key] = credential
                continue
            try:
                await self.bind(key[0], key[1], socks, credential)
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
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    # -- one connection -----------------------------------------------------

    async def _handle(self, key, reader, writer):
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        self._tunnels += 1
        self._port_tunnels[key] = self._port_tunnels.get(key, 0) + 1
        try:
            await self._serve(key, reader, writer)
        finally:
            if task is not None:
                self._tasks.discard(task)
            self._tunnels -= 1
            remaining = self._port_tunnels.get(key, 1) - 1
            if remaining > 0:
                self._port_tunnels[key] = remaining
            else:
                self._port_tunnels.pop(key, None)
            with contextlib.suppress(Exception):
                writer.close()

    async def _serve(self, key, reader, writer):
        if not self._ip_allowed(writer.get_extra_info("peername")):
            self.allowlist_blocked += 1
            return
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
        credential = self._creds.get(key)
        if credential is None:
            await self._reject(key, writer, reason="no credential for this port")
            return
        if not credential.accepts(head):
            await self._reject(key, writer, reason="bad credential")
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
            host = host.strip("[]")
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
            # Strip hop-by-hop proxy headers so credentials never leak upstream.
            clean_headers = []
            for header_line in rest.split(b"\r\n"):
                hname = header_line.partition(b":")[0].strip().lower()
                if hname in (b"proxy-authorization", b"proxy-connection"):
                    continue
                clean_headers.append(header_line)
            request = f"{method} {path} HTTP/1.1\r\n".encode("latin-1") + b"\r\n".join(clean_headers)
        if not host or not 0 < port < 65536:
            await self._respond(writer, b"400 Bad Request")
            return

        socks_port = self._routes.get(key)
        if socks_port is None:
            await self._respond(writer, b"502 Bad Gateway", extra=b"X-Relay: no-upstream\r\n")
            return

        gate = self._gates.get(key)
        wait_cap = max(0.5, self.limits.dial)
        try:
            await asyncio.wait_for(self._global.acquire(), wait_cap)
        except asyncio.TimeoutError:
            await self._respond(
                writer, b"503 Service Unavailable", extra=b"X-Relay: busy\r\n"
            )
            return
        try:
            if gate is not None:
                try:
                    await asyncio.wait_for(gate.acquire(), wait_cap)
                except asyncio.TimeoutError:
                    await self._respond(
                        writer, b"503 Service Unavailable", extra=b"X-Relay: slot-busy\r\n"
                    )
                    return
                try:
                    await self._relay_tunnel(
                        key, socks_port, host, port, tunnel, request, reader, writer
                    )
                finally:
                    gate.release()
            else:
                await self._relay_tunnel(
                    key, socks_port, host, port, tunnel, request, reader, writer
                )
        finally:
            self._global.release()

    async def _relay_tunnel(self, key, socks_port, host, port, tunnel, request, reader, writer):
        try:
            upstream = await self._dial(socks_port, host, port)
        except (FrontError, OSError, asyncio.TimeoutError):
            self._errors_502[key] = self._errors_502.get(key, 0) + 1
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
            await self._pump(key, reader, writer, up_reader, up_writer)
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

    async def _pump(self, key, client_reader, client_writer, up_reader, up_writer):
        idle = self.limits.idle
        half_close_grace = min(30.0, idle)

        async def pipe(source, sink, counter):
            while True:
                data = await asyncio.wait_for(source.read(CHUNK), idle)
                if not data:
                    with contextlib.suppress(Exception):
                        if sink.can_write_eof():
                            sink.write_eof()
                    return
                counter[key] = counter.get(key, 0) + len(data)
                sink.write(data)
                await asyncio.wait_for(sink.drain(), idle)

        t1 = asyncio.create_task(pipe(client_reader, up_writer, self._bytes_out))
        t2 = asyncio.create_task(pipe(up_reader, client_writer, self._bytes_in))
        tasks = [t1, t2]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            errored = any(task.cancelled() or task.exception() is not None for task in done)
            if not errored and pending:
                # One direction closed cleanly (FIN); let the reverse direction
                # finish draining in-flight response bytes instead of truncating.
                await asyncio.wait(pending, timeout=half_close_grace)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _reject(self, key, writer, *, reason):
        """Count, log (rate limited) and challenge a refused CONNECT."""
        peer = writer.get_extra_info("peername") or ("?", 0)
        address = peer[0] if peer else "?"
        now = time.monotonic()
        if len(self._fails) >= MAX_TRACKED_PEERS:
            self._prune_peers(now)
        count, started = self._fails.get(address, (0, now))
        if now - started > self.limits.auth_fail_window:
            count, started = 0, now
        self._fails[address] = (count + 1, started)
        self.rejected += 1
        if now - self._reject_log.get(address, 0.0) >= 5.0:
            self._reject_log[address] = now
            LOG.warning(
                "%s from %s on port %s (%d refused since start)",
                reason,
                address,
                key[1],
                self.rejected,
            )
        if self._over_budget(writer, now=now):
            # Stop answering a source that is guessing: every response is a
            # free oracle. The caller closes the connection.
            return
        await self._respond(
            writer,
            b"407 Proxy Authentication Required",
            extra=b'Proxy-Authenticate: Basic realm="relayd"\r\n',
        )

    def _prune_peers(self, now):
        window = self.limits.auth_fail_window
        stale_fails = [
            addr for addr, (_, started) in self._fails.items() if now - started > window
        ]
        for addr in stale_fails:
            self._fails.pop(addr, None)
        stale_logs = [
            addr for addr, ts in self._reject_log.items() if now - ts > max(60.0, window)
        ]
        for addr in stale_logs:
            self._reject_log.pop(addr, None)
        # Hard cap against coordinated flood from >4096 distinct IPs.
        if len(self._fails) >= MAX_TRACKED_PEERS:
            excess = len(self._fails) - (MAX_TRACKED_PEERS // 2)
            for addr in list(self._fails)[:excess]:
                self._fails.pop(addr, None)
        if len(self._reject_log) >= MAX_TRACKED_PEERS:
            excess = len(self._reject_log) - (MAX_TRACKED_PEERS // 2)
            for addr in list(self._reject_log)[:excess]:
                self._reject_log.pop(addr, None)

    def _over_budget(self, writer, *, now=None):
        """True when this source has burned its auth-failure budget."""
        peer = writer.get_extra_info("peername") or ("?", 0)
        address = peer[0] if peer else "?"
        entry = self._fails.get(address)
        if entry is None:
            return False
        count, started = entry
        now = time.monotonic() if now is None else now
        if now - started > self.limits.auth_fail_window:
            self._fails.pop(address, None)
            return False
        return count >= self.limits.auth_fail_limit

    def _tune(self, writer):
        with contextlib.suppress(Exception):
            transport = writer.transport
            transport.set_write_buffer_limits(high=self.limits.high_water)
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for opt, val in (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4)):
                flag = getattr(socket, opt, None)
                if flag is not None:
                    with contextlib.suppress(OSError):
                        sock.setsockopt(socket.IPPROTO_TCP, flag, val)

    @staticmethod
    async def _respond(writer, status, extra=b""):
        with contextlib.suppress(Exception):
            writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n" + extra + b"\r\n")
            await writer.drain()
