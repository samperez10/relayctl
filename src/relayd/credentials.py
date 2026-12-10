"""Per-port proxy secrets.

One credential for every port means a single leaked ``host:port:user:pass`` line
gives away the whole pool, and the ports are trivially enumerable. Each public
port therefore gets its own random secret, so a leak is worth exactly one port.

``credentials.json`` is separate from ``state.json`` on purpose: the state file is
rewritten on every swap and probe verdict, and secrets do not belong in that hot
path. Rotation keeps the previous secret valid for a grace window so a running
client survives long enough for its line to be replaced.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
import secrets
import threading
import time

from .errors import StateError
from .files import read_json, write_atomic

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

DEFAULT_USER = "relayd"
DEFAULT_GRACE = 900
TOKEN_BYTES = 24  # 192 bits, rendered as 32 URL-safe characters
CREDENTIALS_VERSION = 1


def generate():
    return secrets.token_urlsafe(TOKEN_BYTES)


def valid(value):
    """A credential must not break the ``host:port:user:pass`` line."""
    if not isinstance(value, str) or not value:
        return False
    return ":" not in value and not any(character.isspace() for character in value)


@dataclass(slots=True)
class Secret:
    """The password for one public port, plus the one it replaced."""

    password: str = ""
    previous: str = ""
    previous_until: float = 0.0
    rotated_at: float = 0.0

    @property
    def configured(self):
        return bool(self.password)

    def accepts(self, candidate, now=None):
        if not self.password or not candidate:
            return False
        if hmac.compare_digest(str(candidate), self.password):
            return True
        now = time.time() if now is None else now
        if self.previous and now < self.previous_until:
            return hmac.compare_digest(str(candidate), self.previous)
        return False

    def to_dict(self):
        return {
            "password": self.password,
            "previous": self.previous,
            "previous_until": self.previous_until,
            "rotated_at": self.rotated_at,
        }

    @classmethod
    def from_dict(cls, data):
        data = data if isinstance(data, dict) else {}
        return cls(
            password=str(data.get("password") or ""),
            previous=str(data.get("previous") or ""),
            previous_until=float(data.get("previous_until") or 0.0),
            rotated_at=float(data.get("rotated_at") or 0.0),
        )


@dataclass(slots=True)
class CredentialStore:
    """``credentials.json``: username plus a secret per public port."""

    path: Path
    username: str = DEFAULT_USER
    secrets: dict = field(default_factory=dict)
    legacy_password: str = ""
    legacy_until: float = 0.0
    legacy_adopted_hash: str = ""
    updated_at: float = 0.0
    _mutex: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _depth: int = field(default=0, repr=False)
    _stream: object = field(default=None, repr=False)

    # -- persistence --------------------------------------------------------

    def load(self):
        payload = read_json(self.path, None)
        if payload is None:
            self.secrets = {}
            return self
        if not isinstance(payload, dict):
            raise StateError(f"{self.path} is not a credentials file")
        username = str(payload.get("username") or DEFAULT_USER).strip() or DEFAULT_USER
        ports = payload.get("ports")
        if ports is not None and not isinstance(ports, dict):
            raise StateError(f"{self.path} has a malformed ports map")
        entries = {}
        for raw, value in (ports or {}).items():
            try:
                port = int(raw)
            except (TypeError, ValueError):
                raise StateError(f"{self.path}: port key {raw!r} is not a number") from None
            if not 1 <= port <= 65535:
                raise StateError(f"{self.path}: port {port} is out of range")
            entries[port] = Secret.from_dict(value)
        legacy = payload.get("legacy") if isinstance(payload.get("legacy"), dict) else {}
        self.username = username
        self.secrets = entries
        self.legacy_password = str(legacy.get("password") or "")
        self.legacy_until = float(legacy.get("until") or 0.0)
        self.legacy_adopted_hash = str(legacy.get("adopted_hash") or "")
        self.updated_at = float(payload.get("updated_at") or 0.0)
        return self

    def save(self):
        with self._mutex:
            self.updated_at = time.time()
            payload = {
                "version": CREDENTIALS_VERSION,
                "updated_at": self.updated_at,
                "username": self.username,
                "ports": {
                    str(port): secret.to_dict()
                    for port, secret in sorted(self.secrets.items())
                },
                "legacy": {
                    "password": self.legacy_password,
                    "until": self.legacy_until,
                    "adopted_hash": self.legacy_adopted_hash,
                },
            }
            write_atomic(self.path, json.dumps(payload, indent=1) + "\n")
        return self

    @contextlib.contextmanager
    def locked(self):
        with self._mutex:
            if self._depth == 0:
                acquired = self._acquire()
            else:
                acquired = False
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0 and acquired:
                    self._release()

    def _acquire(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if fcntl is None:
            return False
        handle = os.open(self.path.parent / ".credentials.lock", os.O_CREAT | os.O_RDWR, 0o600)
        self._stream = os.fdopen(handle, "a")
        fcntl.flock(self._stream, fcntl.LOCK_EX)
        return True

    def _release(self):
        stream, self._stream = self._stream, None
        if stream is None:
            return
        try:
            fcntl.flock(stream, fcntl.LOCK_UN)
        finally:
            stream.close()

    # -- reading ------------------------------------------------------------

    def secret(self, port):
        """Read-only view: reading a port must not invent an entry for it."""
        return self.secrets.get(int(port)) or Secret()

    def _entry(self, port):
        """Write path: fetch or create the stored entry."""
        port = int(port)
        entry = self.secrets.get(port)
        if entry is None:
            entry = Secret()
            self.secrets[port] = entry
        return entry

    def password(self, port):
        return self.secret(port).password

    def configured(self, port):
        return self.secret(port).configured

    def legacy_active(self, now=None):
        now = time.time() if now is None else now
        return bool(self.legacy_password) and now < self.legacy_until

    def accepts(self, port, candidate, now=None):
        """True when ``candidate`` is this port's secret, or a live legacy one."""
        if self.secret(port).accepts(candidate, now):
            return True
        now = time.time() if now is None else now
        if self.legacy_active(now):
            return hmac.compare_digest(str(candidate), self.legacy_password)
        return False

    def lines(self, host, ports):
        """``host:port:user:pass`` rows, one per port, in the given order."""
        rows = []
        missing = []
        for port in ports:
            entry = self.secret(port)
            if not entry.configured:
                missing.append(int(port))
                continue
            rows.append(f"{host}:{int(port)}:{self.username}:{entry.password}")
        if missing:
            raise StateError(
                f"no secret configured for port(s) {missing}; "
                "run `relayctl cred rotate <port>` before exporting"
            )
        return rows

    # -- writing ------------------------------------------------------------

    def set_username(self, username):
        candidate = str(username or "").strip()
        if not valid(candidate):
            raise StateError("the username must be non-empty and contain no ':' or spaces")
        self.username = candidate
        return self.username

    def ensure(self, port, *, now=None):
        """Give a port a secret if it has none. Returns the entry."""
        port = int(port)
        entry = self._entry(port)
        if not entry.configured:
            entry.password = generate()
            entry.rotated_at = time.time() if now is None else now
        return entry

    def rotate(self, port, *, grace=DEFAULT_GRACE, now=None):
        """Replace a port's secret; the old one stays valid for ``grace`` seconds."""
        now = time.time() if now is None else now
        entry = self._entry(int(port))
        grace = max(0, int(grace))
        if entry.password and grace:
            entry.previous = entry.password
            entry.previous_until = now + grace
        else:
            entry.previous = ""
            entry.previous_until = 0.0
        entry.password = generate()
        entry.rotated_at = now
        return entry

    def set_password(self, port, password, *, grace=0, now=None):
        now = time.time() if now is None else now
        if not valid(password):
            raise StateError("the password must be non-empty and contain no ':' or spaces")
        entry = self._entry(int(port))
        if entry.password and grace:
            entry.previous = entry.password
            entry.previous_until = now + max(0, int(grace))
        else:
            entry.previous = ""
            entry.previous_until = 0.0
        entry.password = str(password)
        entry.rotated_at = now
        return entry

    def apply_shared(self, password, ports, *, grace=0, now=None):
        """Give every listed port the same secret (explicit override, weaker)."""
        if not valid(password):
            raise StateError("the password must be non-empty and contain no ':' or spaces")
        for port in ports:
            self.set_password(port, password, grace=grace, now=now)
        return password

    def adopt_legacy(self, password, *, grace=DEFAULT_GRACE, now=None):
        """Accept the old shared password once for ``grace`` seconds.

        Re-running with the same legacy password (e.g. after a daemon restart
        while ``RELAYD_LEGACY_PASSWORD`` is still in ``relayd.env``) is a no-op
        so an expired migration window is never extended indefinitely.
        """
        now = time.time() if now is None else now
        if not password:
            return False
        digest = hashlib.sha256(str(password).encode()).hexdigest()
        if self.legacy_adopted_hash == digest:
            return False
        self.legacy_password = str(password)
        self.legacy_until = now + max(0, int(grace))
        self.legacy_adopted_hash = digest
        return True

    def retire(self, ports):
        """Drop secrets for ports that no longer exist."""
        gone = []
        for port in ports:
            if self.secrets.pop(int(port), None) is not None:
                gone.append(int(port))
        return gone

    def expire(self, now=None):
        """Forget previous secrets whose grace has elapsed. Returns how many."""
        now = time.time() if now is None else now
        dropped = 0
        for entry in self.secrets.values():
            if entry.previous and now >= entry.previous_until:
                entry.previous = ""
                entry.previous_until = 0.0
                dropped += 1
        if self.legacy_password and now >= self.legacy_until:
            self.legacy_password = ""
            self.legacy_until = 0.0
            dropped += 1
        return dropped

    # -- reporting ----------------------------------------------------------

    def describe(self, ports, now=None):
        """Safe view for the CLI: never includes a password."""
        now = time.time() if now is None else now
        rows = []
        for port in sorted(int(port) for port in ports):
            entry = self.secret(port)
            rows.append(
                {
                    "port": port,
                    "user": self.username,
                    "configured": entry.configured,
                    "rotated_at": entry.rotated_at or None,
                    "age_s": int(now - entry.rotated_at) if entry.rotated_at else None,
                    "grace_s": (
                        int(entry.previous_until - now)
                        if entry.previous and now < entry.previous_until
                        else 0
                    ),
                }
            )
        return {
            "username": self.username,
            "ports": rows,
            "legacy_grace_s": (
                int(self.legacy_until - now) if self.legacy_active(now) else 0
            ),
        }
