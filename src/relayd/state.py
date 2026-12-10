"""Persistent state, settings, and measured health.

Two files, because they change at different rates and belong to different
writers:

* ``state.json`` — slots and settings. Rewritten on every assignment change.
* ``stats.json`` — probe results. Rewritten every probe round, so it is kept
  away from the assignment file to keep that write window small.

Both are written through :func:`relayd.files.write_atomic` under an advisory
lock, so a 100-port reload never exposes a partial file.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import threading
import time

from .errors import StateError
from .files import read_json, write_atomic

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

STATE_VERSION = 1
STATS_VERSION = 1

DEFAULT_PROBE_URL = "http://www.gstatic.com/generate_204"
DEFAULT_CHAIN_URL = DEFAULT_PROBE_URL
DEFAULT_CHAIN_MARKERS = ()
DEFAULT_CHAIN_BLOCKERS = ("just a moment", "cf-chl", "challenge-platform")


def _as_int(value, default, *, low=None, high=None):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    if low is not None:
        number = max(low, number)
    if high is not None:
        number = min(high, number)
    return number


def _as_float(value, default, *, low=None, high=None):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if low is not None:
        number = max(low, number)
    if high is not None:
        number = min(high, number)
    return number


def _as_tuple(value, default):
    if value is None:
        return default
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",")]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip() for part in value]
    else:
        return default
    return tuple(item for item in items if item)


def normalise_allow_ip(value):
    """Validate and normalise one IPv4, IPv6, or CIDR allowlist address."""
    text = str(value or "").strip()
    if not text:
        raise ValueError("IP address cannot be empty")
    net = ipaddress.ip_network(text, strict=False)
    if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
        return str(net.network_address)
    return str(net)


def _clean_label(value):
    text = " ".join(str(value or "").split())
    return text[:32]


@dataclass(slots=True)
class AllowEntry:
    """One saved egress IP/CIDR with an enable checkbox and optional label."""

    ip: str
    enabled: bool = True
    label: str = ""

    def to_dict(self):
        return {"ip": self.ip, "enabled": bool(self.enabled), "label": self.label}

    @classmethod
    def from_dict(cls, raw):
        if isinstance(raw, cls):
            return cls(
                ip=normalise_allow_ip(raw.ip),
                enabled=bool(raw.enabled),
                label=_clean_label(raw.label),
            )
        if isinstance(raw, str):
            return cls(ip=normalise_allow_ip(raw), enabled=True, label="")
        if isinstance(raw, dict):
            return cls(
                ip=normalise_allow_ip(raw.get("ip", "")),
                enabled=bool(raw.get("enabled", True)),
                label=_clean_label(raw.get("label", "")),
            )
        raise ValueError(f"invalid allowlist entry: {raw!r}")


def _normalise_allow_entries(raw):
    if not raw:
        return ()
    entries = []
    seen = set()
    for item in raw:
        try:
            entry = AllowEntry.from_dict(item)
        except ValueError:
            continue
        if entry.ip in seen:
            continue
        seen.add(entry.ip)
        entries.append(entry)
    return tuple(entries)


@dataclass(slots=True)
class Settings:
    """Tunables. Every field has a sane default: an empty state file works."""

    probe_interval: int = 60
    chain_interval: int = 600
    timeout: float = 8.0
    global_cap: int = 400
    per_slot_cap: int = 8
    drain_grace: float = 5.0
    failures: int = 2
    cooldown: int = 600
    auth_grace: int = 900
    auto_swap: bool = True
    max_outbounds: int = 200
    inbound_pool_size: int = 32
    standby_probes_per_round: int = 3
    max_swaps_per_hour: int = 3
    api_port: int = 19190
    bind_ip: str = "0.0.0.0"
    public_host: str = ""
    allow_from: tuple[str, ...] = ()
    allow_entries: tuple[AllowEntry, ...] = ()
    probe_url: str = DEFAULT_PROBE_URL
    canary_url: str = DEFAULT_PROBE_URL
    chain_url: str = DEFAULT_CHAIN_URL
    chain_markers: tuple[str, ...] = DEFAULT_CHAIN_MARKERS
    chain_blockers: tuple[str, ...] = DEFAULT_CHAIN_BLOCKERS

    def allowlist_spec(self):
        """Return ``(enforced, enabled_ips)`` for data-plane enforcement.

        * 0 saved entries -> ``(False, ())`` (auth-only open on fresh installs).
        * >= 1 saved entries -> ``(True, tuple_of_enabled_ips)`` (if all entries
          are unchecked, ``(True, ())`` blocks all non-loopback traffic).
        """
        if not self.allow_entries:
            return False, ()
        return True, tuple(entry.ip for entry in self.allow_entries if entry.enabled)

    def normalised(self):
        self.probe_interval = _as_int(self.probe_interval, 60, low=10, high=3600)
        self.chain_interval = _as_int(self.chain_interval, 600, low=60, high=86400)
        self.timeout = _as_float(self.timeout, 8.0, low=1.0, high=60.0)
        self.global_cap = _as_int(self.global_cap, 400, low=1, high=10000)
        self.per_slot_cap = _as_int(self.per_slot_cap, 8, low=1, high=1000)
        self.drain_grace = _as_float(self.drain_grace, 5.0, low=0.0, high=60.0)
        self.failures = _as_int(self.failures, 2, low=1, high=20)
        self.cooldown = _as_int(self.cooldown, 600, low=10, high=86400)
        self.auth_grace = _as_int(self.auth_grace, 900, low=0, high=86400)
        self.auto_swap = bool(self.auto_swap)
        self.max_outbounds = _as_int(self.max_outbounds, 200, low=1, high=1000)
        self.inbound_pool_size = _as_int(self.inbound_pool_size, 32, low=8, high=100)
        self.standby_probes_per_round = _as_int(
            self.standby_probes_per_round, 3, low=0, high=20
        )
        self.max_swaps_per_hour = _as_int(self.max_swaps_per_hour, 3, low=1, high=60)
        self.api_port = _as_int(self.api_port, 19190, low=1024, high=65535)
        self.allow_from = _as_tuple(self.allow_from, ())
        self.allow_entries = _normalise_allow_entries(self.allow_entries)
        if self.allow_entries:
            self.allow_from = tuple(entry.ip for entry in self.allow_entries if entry.enabled)
        elif self.allow_from:
            # Backwards-compatible migration from legacy flat allow_from lists.
            migrated = _normalise_allow_entries(self.allow_from)
            if migrated:
                self.allow_entries = migrated
                self.allow_from = tuple(entry.ip for entry in migrated)
        self.chain_markers = _as_tuple(self.chain_markers, DEFAULT_CHAIN_MARKERS)
        self.chain_blockers = _as_tuple(self.chain_blockers, DEFAULT_CHAIN_BLOCKERS)
        if not str(self.bind_ip).strip():
            self.bind_ip = "0.0.0.0"
        if not str(self.canary_url).strip():
            self.canary_url = DEFAULT_PROBE_URL
        return self

    def to_dict(self):
        data = {
            name: getattr(self, name)
            for name in (
                "probe_interval",
                "chain_interval",
                "timeout",
                "global_cap",
                "per_slot_cap",
                "drain_grace",
                "failures",
                "cooldown",
                "auth_grace",
                "auto_swap",
                "max_outbounds",
                "inbound_pool_size",
                "standby_probes_per_round",
                "max_swaps_per_hour",
                "api_port",
                "bind_ip",
                "public_host",
                "allow_from",
                "probe_url",
                "canary_url",
                "chain_url",
                "chain_markers",
                "chain_blockers",
            )
        }
        for name in ("allow_from", "chain_markers", "chain_blockers"):
            data[name] = list(data[name])
        data["allow_entries"] = [entry.to_dict() for entry in self.allow_entries]
        return data

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            return cls().normalised()
        known = cls.to_dict(cls())
        payload = {}
        for name, fallback in known.items():
            value = data.get(name, fallback)
            payload[name] = value
        # If allow_entries is explicitly provided as an empty list, honour it
        # (clearing the allowlist) rather than reviving stale allow_from entries.
        if "allow_entries" in data and not data.get("allow_entries"):
            payload["allow_from"] = ()
        return cls(**payload).normalised()


@dataclass(slots=True)
class Slot:
    """One public port and the engine path behind it."""

    port: int
    socks_port: int
    node_id: str
    bind_ip: str = "0.0.0.0"
    pinned: bool = False
    created_at: float = 0.0

    @property
    def key(self):
        return (self.bind_ip, self.port)

    def to_dict(self):
        return {
            "port": self.port,
            "socks_port": self.socks_port,
            "node_id": self.node_id,
            "bind_ip": self.bind_ip,
            "pinned": self.pinned,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data):
        try:
            slot = cls(
                port=int(data["port"]),
                socks_port=int(data["socks_port"]),
                node_id=str(data["node_id"]),
                bind_ip=str(data.get("bind_ip") or "0.0.0.0"),
                pinned=bool(data.get("pinned", False)),
                created_at=float(data.get("created_at") or 0.0),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise StateError(f"state.json has an invalid slot: {exc}") from None
        return slot


@dataclass(slots=True)
class State:
    version: int = STATE_VERSION
    updated_at: float = 0.0
    settings: Settings = field(default_factory=Settings)
    slots: list = field(default_factory=list)

    def find(self, port, bind_ip=None):
        for slot in self.slots:
            if slot.port == port and (bind_ip is None or slot.bind_ip == bind_ip):
                return slot
        return None

    def to_dict(self):
        return {
            "version": STATE_VERSION,
            "updated_at": self.updated_at,
            "settings": self.settings.to_dict(),
            "slots": [slot.to_dict() for slot in self.slots],
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise StateError("state.json is not an object")
        settings = Settings.from_dict(data.get("settings") or {})
        slots = []
        for entry in data.get("slots") or []:
            if not isinstance(entry, dict):
                raise StateError("state.json contains a non-object slot")
            slots.append(Slot.from_dict(entry))
        return cls(
            version=_as_int(data.get("version"), STATE_VERSION, low=1),
            updated_at=_as_float(data.get("updated_at"), 0.0),
            settings=settings,
            slots=slots,
        )


class StateStore:
    """Reader/writer for ``state.json`` with a lock and atomic replace.

    The lock is reentrant: flock is per open file description, so a second
    ``locked()`` in the same process would block forever without the depth
    counter and the mutex around it.
    """

    def __init__(self, path):
        self.path = Path(path)
        self._mutex = threading.RLock()
        self._depth = 0
        self._stream = None

    def load(self):
        payload = read_json(self.path, None)
        if payload is None:
            return State(settings=Settings().normalised())
        try:
            state = State.from_dict(payload)
        except StateError:
            raise
        except (ValueError, TypeError, AttributeError) as exc:
            raise StateError(f"{self.path} cannot be read: {exc}") from None
        seen = set()
        for slot in state.slots:
            if slot.key in seen:
                raise StateError(
                    f"{self.path} assigns {slot.bind_ip}:{slot.port} twice; "
                    "remove one slot with relayctl slot rm"
                )
            seen.add(slot.key)
        return state

    def save(self, state):
        state.updated_at = time.time()
        write_atomic(self.path, json.dumps(state.to_dict(), indent=1) + "\n")
        return state

    @contextmanager
    def locked(self):
        with self._mutex:
            if self._depth == 0:
                self._acquire()
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0:
                    self._release()

    def _acquire(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if fcntl is None:
            return
        handle = os.open(self.path.parent / ".state.lock", os.O_CREAT | os.O_RDWR, 0o600)
        self._stream = os.fdopen(handle, "a")
        fcntl.flock(self._stream, fcntl.LOCK_EX)

    def _release(self):
        stream, self._stream = self._stream, None
        if stream is None:
            return
        try:
            fcntl.flock(stream, fcntl.LOCK_UN)
        finally:
            stream.close()


@dataclass(slots=True)
class Health:
    """What the probes last saw for one node."""

    latency_ms: float | None = None
    exit_ip: str = ""
    last_ok: float | None = None
    last_check: float | None = None
    failures: int = 0
    checks: int = 0
    quarantined_until: float | None = None
    last_error: str = ""
    chain_ok: bool | None = None
    chain_ms: float | None = None

    def quarantined(self, now=None):
        now = time.time() if now is None else now
        return self.quarantined_until is not None and self.quarantined_until > now

    def fresh(self, within, now=None):
        now = time.time() if now is None else now
        return self.last_ok is not None and now - self.last_ok <= within

    def to_dict(self):
        return {
            "latency_ms": self.latency_ms,
            "exit_ip": self.exit_ip,
            "last_ok": self.last_ok,
            "last_check": self.last_check,
            "failures": self.failures,
            "checks": self.checks,
            "quarantined_until": self.quarantined_until,
            "last_error": self.last_error,
            "chain_ok": self.chain_ok,
            "chain_ms": self.chain_ms,
        }

    @classmethod
    def from_dict(cls, data):
        data = data if isinstance(data, dict) else {}
        return cls(
            latency_ms=(
                _as_float(data["latency_ms"], 0.0) if data.get("latency_ms") else None
            ),
            exit_ip=str(data.get("exit_ip") or ""),
            last_ok=(_as_float(data["last_ok"], 0.0) if data.get("last_ok") else None),
            last_check=(
                _as_float(data["last_check"], 0.0) if data.get("last_check") else None
            ),
            failures=_as_int(data.get("failures"), 0, low=0),
            checks=_as_int(data.get("checks"), 0, low=0),
            quarantined_until=(
                _as_float(data["quarantined_until"], 0.0)
                if data.get("quarantined_until")
                else None
            ),
            last_error=str(data.get("last_error") or ""),
            chain_ok=(data.get("chain_ok") if data.get("chain_ok") is not None else None),
            chain_ms=(
                _as_float(data["chain_ms"], 0.0) if data.get("chain_ms") else None
            ),
        )


class StatsStore:
    """Probe results keyed by fingerprint, so re-importing keeps the history."""

    def __init__(self, path):
        self.path = Path(path)
        self.updated_at = 0.0
        self._health = {}
        self._dirty = False

    def load(self):
        payload = read_json(self.path, None)
        if not isinstance(payload, dict):
            self._health = {}
            self._dirty = False
            return self
        entries = payload.get("health")
        self._health = {}
        if isinstance(entries, dict):
            for key, value in entries.items():
                self._health[str(key)] = Health.from_dict(value)
        self.updated_at = _as_float(payload.get("updated_at"), 0.0)
        self._dirty = False
        return self

    def save(self, *, force=False):
        if not force and not self._dirty and self.path.exists():
            return self
        self.updated_at = time.time()
        payload = {
            "version": STATS_VERSION,
            "updated_at": self.updated_at,
            "health": {key: value.to_dict() for key, value in self._health.items()},
        }
        # stats.json is ephemeral probe telemetry; atomic replace without fsync
        # avoids stalling active tunnels on shared droplet SSDs every 60 s.
        write_atomic(self.path, json.dumps(payload, separators=(",", ":")) + "\n", sync=False)
        self._dirty = False
        return self

    def health(self, fingerprint):
        entry = self._health.get(fingerprint)
        if entry is None:
            entry = Health()
            self._health[fingerprint] = entry
        return entry

    def success(self, fingerprint, *, latency_ms=None, exit_ip=None, now=None):
        now = time.time() if now is None else now
        entry = self.health(fingerprint)
        entry.failures = 0
        entry.quarantined_until = None
        entry.last_ok = now
        entry.last_check = now
        entry.checks += 1
        entry.last_error = ""
        if latency_ms is not None:
            entry.latency_ms = float(latency_ms)
        if exit_ip:
            entry.exit_ip = str(exit_ip)
        self._dirty = True
        return entry

    def failure(self, fingerprint, *, error, threshold, cooldown, now=None):
        now = time.time() if now is None else now
        entry = self.health(fingerprint)
        entry.failures += 1
        entry.last_check = now
        entry.checks += 1
        entry.last_error = str(error)[:200]
        if entry.failures >= threshold:
            entry.quarantined_until = now + cooldown
        self._dirty = True
        return entry

    def set(self, fingerprint, **fields):
        entry = self.health(fingerprint)
        for name, value in fields.items():
            if hasattr(entry, name):
                setattr(entry, name, value)
                self._dirty = True
        return entry

    def prune(self, fingerprints):
        keep = set(fingerprints)
        removed = [key for key in self._health if key not in keep]
        for key in removed:
            del self._health[key]
        if removed:
            self._dirty = True
        return len(removed)
