"""Rust data-plane adapter: supervises ``relayd-front`` over a Unix control socket.

Implements the same surface as :class:`relayd.front.Front` so ``Service`` can
switch between the native Rust ``tokio`` data plane and the pure-Python
fallback transparently.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import socket
import time
from pathlib import Path

from .errors import FrontError
from .front import LOOPBACK, Credential, Limits

LOG = logging.getLogger("relayd")
MAX_LOG_BYTES = 5 * 1024 * 1024
STATS_CACHE_TTL = 0.25


def _cred_payload(credential):
    if credential is None:
        return None
    return {
        "user": credential.user,
        "passwords": list(credential.passwords),
        "expiring": [[secret, float(until)] for secret, until in credential.expiring],
        "anonymous": bool(credential.anonymous),
    }


def _parse_key(text):
    host, _, port_text = str(text).rpartition(":")
    host = host.strip("[]")
    return (host, int(port_text))


class RustFront:
    """Drop-in replacement for :class:`Front` backed by the ``relayd-front`` binary."""

    kind = "rust"

    def __init__(self, binary, socket_path, limits=None, *, log_path=None, on_tunnel=None):
        self.binary = str(binary)
        self.socket_path = Path(socket_path)
        self.log_path = Path(log_path) if log_path is not None else None
        self.limits = limits or Limits()
        self.on_tunnel = on_tunnel
        self._proc = None
        self._log = None
        self._routes = {}
        self._creds = {}
        self._bound = set()
        self._tunnels = 0
        self._port_tunnels = {}
        self._errors_502 = {}
        self._bytes_in = {}
        self._bytes_out = {}
        self._stats_at = 0.0
        self._allow_enforced = False
        self._allow_cidrs = ()
        self.allowlist_blocked = 0
        self.rejected = 0
        self.failed = {}

    @property
    def pid(self):
        return self._proc.pid if self.running else None

    @property
    def running(self):
        return self._proc is not None and self._proc.returncode is None

    @property
    def routes(self):
        return dict(self._routes)

    @property
    def bound(self):
        return set(self._bound)

    @property
    def ports(self):
        return sorted(port for _, port in self._routes)

    @property
    def tunnels(self):
        self._maybe_refresh_stats_sync()
        return self._tunnels

    def tunnels_for(self, key):
        self._maybe_refresh_stats_sync()
        return self._port_tunnels.get((str(key[0]), int(key[1])), 0)

    def port_metrics(self):
        """Return cumulative per-public-port traffic, active tunnel, and 502 counters."""
        self._maybe_refresh_stats_sync()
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
        self._maybe_refresh_stats_sync()
        return dict(self._port_tunnels)

    def credential_for(self, host, port):
        return self._creds.get((str(host), int(port)))

    def authenticated(self, host=None, port=None):
        if host is not None and port is not None:
            credential = self.credential_for(host, port)
            return bool(credential and credential.enabled and not credential.anonymous)
        return all(
            credential is not None and credential.enabled and not credential.anonymous
            for credential in self._creds.values()
        )

    # -- subprocess lifecycle -----------------------------------------------

    async def start(self):
        if self.running:
            return self
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            os.unlink(self.socket_path)
        argv = [
            self.binary,
            "--control",
            str(self.socket_path),
            "--pdeathsig",
            "--global-cap",
            str(self.limits.global_cap),
            "--per-slot-cap",
            str(self.limits.per_slot_cap),
            "--dial",
            f"{self.limits.dial:.3f}",
            "--header",
            f"{self.limits.header:.3f}",
            "--idle",
            f"{self.limits.idle:.3f}",
            "--max-header",
            str(self.limits.max_header),
            "--retries",
            str(self.limits.retries),
            "--auth-fail-limit",
            str(self.limits.auth_fail_limit),
            "--auth-fail-window",
            f"{self.limits.auth_fail_window:.3f}",
        ]
        stderr = asyncio.subprocess.DEVNULL
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                if self.log_path.exists() and self.log_path.stat().st_size > MAX_LOG_BYTES:
                    self.log_path.replace(self.log_path.with_suffix(".log.1"))
            self._log = open(self.log_path, "ab")
            stderr = self._log
        try:
            self._proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=stderr,
            )
        except OSError as exc:
            self._close_log()
            raise FrontError(f"could not start {self.binary}: {exc}") from None

        deadline = asyncio.get_running_loop().time() + 5.0
        last_err = None
        while asyncio.get_running_loop().time() < deadline:
            if self._proc.returncode is not None:
                code = self._proc.returncode
                await self.stop()
                raise FrontError(f"{self.binary} exited early with code {code}")
            try:
                reply = await self._rpc({"cmd": "ping"}, timeout=0.5)
                if reply.get("ok"):
                    if self._allow_enforced or self._allow_cidrs:
                        await self._rpc(
                            {
                                "cmd": "set_allowlist",
                                "enforced": self._allow_enforced,
                                "cidrs": list(self._allow_cidrs),
                            },
                            timeout=2.0,
                        )
                    return self
            except FrontError as exc:
                last_err = exc
            await asyncio.sleep(0.05)

        await self.stop()
        raise FrontError(f"{self.binary} did not answer ping on {self.socket_path}: {last_err}")

    async def stop(self):
        if self.running:
            with contextlib.suppress(FrontError):
                await self._rpc({"cmd": "stop_accepting"}, timeout=1.5)
        proc, self._proc = self._proc, None
        if proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
        self._close_log()
        with contextlib.suppress(OSError):
            os.unlink(self.socket_path)
        self._routes.clear()
        self._creds.clear()
        self._bound.clear()
        self._port_tunnels.clear()
        self._tunnels = 0

    def _close_log(self):
        log, self._log = self._log, None
        if log is not None:
            with contextlib.suppress(OSError):
                log.close()

    # -- listener operations ------------------------------------------------

    async def bind(self, host, port, socks_port, credential=None):
        key = (str(host), int(port))
        if key in self._bound:
            raise FrontError(f"{key[0]}:{key[1]} is already bound")
        if key[0] not in LOOPBACK and not key[0].startswith("127.") and (
            credential is None or not credential.enabled
        ):
            raise FrontError(f"refusing to bind {key[0]}:{key[1]} without a credential")
        effective = (
            credential
            if credential is not None
            else Credential(anonymous=key[0] in LOOPBACK or key[0].startswith("127."))
        )
        await self._rpc(
            {
                "cmd": "bind",
                "host": key[0],
                "port": key[1],
                "socks_port": int(socks_port),
                "credential": _cred_payload(effective),
            }
        )
        self._bound.add(key)
        self._routes[key] = int(socks_port)
        self._creds[key] = effective
        self.failed.pop(key, None)
        return key

    async def unbind(self, host, port):
        key = (str(host), int(port))
        reply = await self._rpc({"cmd": "unbind", "host": key[0], "port": key[1]})
        self._bound.discard(key)
        self._routes.pop(key, None)
        self._creds.pop(key, None)
        self._port_tunnels.pop(key, None)
        return bool(reply.get("removed"))

    async def rebind(self, routes):
        wanted = {}
        payload_routes = []
        for (host, port), value in routes.items():
            key = (str(host), int(port))
            if isinstance(value, tuple):
                socks, credential = value
            else:
                socks, credential = value, None
            effective = (
                credential
                if credential is not None
                else Credential(anonymous=key[0] in LOOPBACK or key[0].startswith("127."))
            )
            wanted[key] = (int(socks), effective)
            payload_routes.append(
                {
                    "host": key[0],
                    "port": key[1],
                    "socks_port": int(socks),
                    "credential": _cred_payload(credential),
                }
            )
        reply = await self._rpc({"cmd": "rebind", "routes": payload_routes}, timeout=10.0)
        bound = {(str(h), int(p)) for h, p in reply.get("bound", ())}
        self._bound = bound
        self.failed = {
            _parse_key(k): str(v) for k, v in (reply.get("failed") or {}).items()
        }
        self._routes = {key: wanted[key][0] for key in bound if key in wanted}
        self._creds = {key: wanted[key][1] for key in bound if key in wanted}

    def set_credential(self, host, port, credential):
        """Replace a listener's credential in place (hot rotation)."""
        key = (str(host), int(port))
        if key not in self._bound:
            raise FrontError(f"{key[0]}:{key[1]} is not bound")
        if credential is None or not credential.enabled:
            raise FrontError(f"refusing to leave {key[0]}:{key[1]} without a credential")
        self._rpc_sync(
            {
                "cmd": "set_credential",
                "host": key[0],
                "port": key[1],
                "credential": _cred_payload(credential),
            }
        )
        self._creds[key] = credential
        return credential

    def set_allowlist(self, enforced, cidrs=()):
        """Push the source-IP allowlist live to ``relayd-front``."""
        self._allow_enforced = bool(enforced)
        self._allow_cidrs = tuple(str(item) for item in (cidrs or ()))
        if self.running:
            self._rpc_sync(
                {
                    "cmd": "set_allowlist",
                    "enforced": self._allow_enforced,
                    "cidrs": list(self._allow_cidrs),
                }
            )

    async def stop_accepting(self):
        if self.running:
            await self._rpc({"cmd": "stop_accepting"})
        self._bound.clear()
        self._routes.clear()
        self._creds.clear()

    async def drain(self, grace=None):
        grace = self.limits.dial if grace is None else max(0.0, float(grace))
        if self.running:
            await self._rpc({"cmd": "drain", "grace_s": grace}, timeout=grace + 5.0)
        self._bound.clear()
        self._routes.clear()
        self._creds.clear()

    async def refresh_stats(self):
        if not self.running:
            return
        try:
            reply = await self._rpc({"cmd": "stats"}, timeout=1.0)
        except FrontError:
            return
        self._apply_stats(reply)

    def _maybe_refresh_stats_sync(self):
        if not self.running:
            return
        now = time.monotonic()
        if now - self._stats_at < STATS_CACHE_TTL:
            return
        try:
            reply = self._rpc_sync({"cmd": "stats"}, timeout=0.25)
        except FrontError:
            return
        self._apply_stats(reply)

    def _apply_stats(self, reply):
        self._stats_at = time.monotonic()
        self._tunnels = int(reply.get("tunnels", 0))
        self.rejected = int(reply.get("rejected", 0))
        self.allowlist_blocked = int(reply.get("allowlist_blocked", 0))
        port_tunnels = {}
        errors_502 = {}
        bytes_in = {}
        bytes_out = {}
        for key_str, info in (reply.get("per_port") or {}).items():
            try:
                key = _parse_key(key_str)
            except ValueError:
                continue
            tunnels = int(info.get("tunnels", 0))
            if tunnels:
                port_tunnels[key] = tunnels
            errors_502[key] = int(info.get("errors_502", 0))
            bytes_in[key] = int(info.get("bytes_in", 0))
            bytes_out[key] = int(info.get("bytes_out", 0))
        self._port_tunnels = port_tunnels
        self._errors_502 = errors_502
        self._bytes_in = bytes_in
        self._bytes_out = bytes_out

    # -- Unix socket RPC ----------------------------------------------------

    async def _rpc(self, payload, timeout=5.0):
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.socket_path)),
                timeout=timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise FrontError(f"cannot reach relayd-front at {self.socket_path}: {exc}") from None
        try:
            writer.write(raw)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        except (OSError, asyncio.TimeoutError) as exc:
            raise FrontError(f"relayd-front RPC failed: {exc}") from None
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        if not line:
            raise FrontError("relayd-front closed control connection unexpectedly")
        try:
            reply = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FrontError(f"invalid relayd-front reply: {exc}") from None
        if not reply.get("ok"):
            raise FrontError(str(reply.get("error") or "relayd-front error"))
        return reply

    def _rpc_sync(self, payload, timeout=2.0):
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(str(self.socket_path))
            sock.sendall(raw)
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
        except OSError as exc:
            raise FrontError(f"relayd-front RPC failed: {exc}") from None
        finally:
            with contextlib.suppress(OSError):
                sock.close()
        line = b"".join(chunks).split(b"\n", 1)[0]
        if not line:
            raise FrontError("relayd-front closed control connection unexpectedly")
        try:
            reply = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FrontError(f"invalid relayd-front reply: {exc}") from None
        if not reply.get("ok"):
            raise FrontError(str(reply.get("error") or "relayd-front error"))
        return reply
