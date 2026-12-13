"""Control socket: one JSON request per line over a unix socket.

The CLI and the interactive menu both speak this protocol, so there is exactly
one code path behind a keypress and a cron job.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path
import socket
import stat

from . import VERSION
from .errors import ControlError, RelayError

OPS = {
    "status": "status",
    "ports": "ports",
    "nodes": "nodes",
    "node.add": "node_add",
    "node.import": "node_import",
    "node.rm": "node_remove",
    "node.enable": "node_enable",
    "node.disable": "node_enable",
    "node.probe": "node_probe",
    "node.prune": "node_prune",
    "slot.add": "slot_add",
    "slot.rm": "slot_remove",
    "slot.swap": "slot_swap",
    "slot.pin": "slot_pin",
    "engine.restart": "engine_restart",
    "probe": "probe_all",
    "chain": "chain_test",
    "cred.list": "cred_list",
    "cred.rotate": "cred_rotate",
    "cred.set": "cred_set",
    "live": "live",
    "usage": "usage",
    "settings.get": "settings_get",
    "settings.set": "settings_set",
    "allowlist.get": "allowlist_get",
    "allowlist.set": "allowlist_set",
    "export": "export",
    "firewall": "firewall",
    "bootstrap": "bootstrap",
}

DEFAULT_TIMEOUT = 60.0
LONG_TIMEOUT = 900.0
REQUEST_READ_TIMEOUT = 15.0
REQUEST_LIMIT = 16 * 1024 * 1024


def default_root():
    configured = os.environ.get("RELAYD_ROOT")
    if configured:
        return Path(configured)
    system = Path("/etc/relayd")
    if system.exists() or _writable(system.parent):
        return system
    return Path.home() / ".relayd"


def default_socket():
    configured = os.environ.get("RELAYD_SOCKET")
    if configured:
        return Path(configured)
    preferred = Path("/run/relayd/relayd.sock")
    if preferred.exists() or _writable(preferred.parent):
        return preferred
    legacy = Path("/run/relayd.sock")
    if legacy.exists() or _writable(legacy.parent):
        return legacy
    return Path.home() / ".relayd" / "relayd.sock"


def _writable(path):
    try:
        return os.access(path, os.W_OK)
    except OSError:
        return False


class ControlServer:
    def __init__(self, path, service):
        self.path = Path(path)
        self.service = service
        self.server = None
        self._tasks = set()

    async def start(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            # Any failure here is tolerated: if the directory is read-only the
            # bind below reports it with a message that names the real cause.
            with contextlib.suppress(OSError):
                os.unlink(self.path)
            # A bootstrap request carries a whole panel export (~200 KB), so the
            # stream limit must sit well above the 64 KiB default.
            self.server = await asyncio.start_unix_server(
                self._handle, path=str(self.path), limit=REQUEST_LIMIT
            )
        except OSError as exc:
            raise ControlError(
                f"cannot create the control socket at {self.path}: {exc}. "
                "Under systemd, ProtectSystem=strict makes the parent directory "
                "read-only unless the unit lists it in ReadWritePaths."
            ) from None
        with contextlib.suppress(OSError):
            os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR)
        return self

    async def stop(self):
        server, self.server = self.server, None
        if server is None:
            return
        server.close()
        with contextlib.suppress(Exception):
            await server.wait_closed()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        with contextlib.suppress(OSError):
            os.unlink(self.path)

    async def _handle(self, reader, writer):
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        payload = None
        try:
            line = await asyncio.wait_for(reader.readline(), REQUEST_READ_TIMEOUT)
            if not line:
                return
            request = json.loads(line)
            result = await self.dispatch(request)
            payload = {"ok": True, "daemon": VERSION, "result": result}
        except RelayError as exc:
            payload = {"ok": False, "daemon": VERSION, "error": str(exc), "code": exc.code}
        except asyncio.LimitOverrunError:
            payload = {
                "ok": False,
                "daemon": VERSION,
                "error": "request is too large",
                "code": "bad_request",
            }
        except json.JSONDecodeError as exc:
            payload = {
                "ok": False,
                "daemon": VERSION,
                "error": f"invalid request: {exc}",
                "code": "bad_request",
            }
        except (TypeError, ValueError) as exc:
            payload = {
                "ok": False,
                "daemon": VERSION,
                "error": f"invalid arguments: {exc}",
                "code": "bad_request",
            }
        except Exception as exc:  # noqa: BLE001  (the daemon must answer, not die)
            payload = {
                "ok": False,
                "daemon": VERSION,
                "error": f"{type(exc).__name__}: {exc}",
                "code": "internal",
            }
        finally:
            if task is not None:
                self._tasks.discard(task)
            if payload is not None:
                with contextlib.suppress(Exception):
                    writer.write(json.dumps(payload, default=str).encode() + b"\n")
                    await writer.drain()
            with contextlib.suppress(Exception):
                writer.close()

    async def dispatch(self, request):
        if not isinstance(request, dict):
            raise ControlError("request must be a JSON object")
        op = request.get("op")
        if op not in OPS:
            raise ControlError(
                f"unknown operation {op!r}; this daemon is {VERSION} — "
                "a newer relayctl needs a restarted relayd"
            )
        args = request.get("args") or {}
        if not isinstance(args, dict):
            raise ControlError("args must be an object")
        method = getattr(self.service, OPS[op])
        result = method(**args)
        if asyncio.iscoroutine(result):
            result = await result
        return result


class ControlClient:
    """One request per connection, with a version handshake.

    Every reply carries the daemon's version. A mismatch is refused outright:
    a stale daemon answering a newer CLI is how ``unknown operation
    'cred.list'`` used to happen, and no reply from it can be trusted to mean
    what the caller thinks.
    """

    def __init__(self, path=None, timeout=DEFAULT_TIMEOUT):
        self.path = Path(path) if path else default_socket()
        self.timeout = timeout
        self.daemon_version = None

    @staticmethod
    def _mismatch(daemon):
        if daemon is None:
            return (
                "the running relayd predates the version handshake, so it cannot be "
                f"trusted. This relayctl is {VERSION}. Run: systemctl restart relayd"
            )
        return (
            f"daemon is {daemon}, this relayctl is {VERSION}. "
            "Run: systemctl restart relayd"
        )

    def call(self, op, timeout=None, **args):
        if op not in OPS:
            raise ControlError(f"unknown operation {op!r}")
        try:
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError as exc:
            raise ControlError(f"unix sockets are unavailable here: {exc}") from None
        try:
            connection.settimeout(timeout or self.timeout)
            connection.connect(str(self.path))
            stream = connection.makefile("rwb")
            stream.write(json.dumps({"op": op, "args": args}).encode() + b"\n")
            stream.flush()
            line = stream.readline()
        except FileNotFoundError:
            raise ControlError(
                f"daemon is not running: {self.path} does not exist"
            ) from None
        except (ConnectionRefusedError, ConnectionResetError):
            raise ControlError(
                f"daemon is not answering on {self.path}; is relayd running?"
            ) from None
        except socket.timeout:
            raise ControlError(f"daemon did not answer within {timeout or self.timeout}s") from None
        except OSError as exc:
            raise ControlError(f"cannot talk to the daemon: {exc}") from None
        finally:
            with contextlib.suppress(Exception):
                connection.close()
        if not line:
            raise ControlError("daemon closed the connection without answering")
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            raise ControlError("daemon sent a malformed answer") from None
        daemon = payload.get("daemon")
        self.daemon_version = daemon
        if not payload.get("ok"):
            error = payload.get("error") or "daemon reported an error"
            if payload.get("code") == "internal" or "unknown operation" in str(error):
                raise ControlError(f"{error} ({self._mismatch(daemon)})") from None
            raise ControlError(error)
        if daemon != VERSION:
            raise ControlError(self._mismatch(daemon))
        return payload.get("result")
