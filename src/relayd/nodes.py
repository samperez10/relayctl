"""Node inventory: share-link parsing, fingerprints, and the registry.

A node's URI is the only authoritative record of how to reach it. Server,
credentials and transport are derived from that link at load time, so the file
can never disagree with the dial that actually happens.

The registry is a single JSON document, read and written under a lock. Adding a
link whose fingerprint already exists is a no-op, which makes re-importing the
same panel export idempotent.
"""
from __future__ import annotations

import base64
import binascii
from functools import lru_cache
import hashlib
import ipaddress
import json
import re
import time
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import parse_qs, unquote

from .errors import NodeError, StateError, UnknownNode
from .files import read_json, write_atomic

TIERS = ("premium", "free", "recommend", "ss", "custom")

# Section name -> scheme, in the order a merged inventory is read. Both
# spellings are accepted so a hand-written file cannot be silently ignored.
SECTION_ORDER = (
    ("vless_reality", "vless"),
    ("vless_xhttp", "vless"),
    ("vless", "vless"),
    ("vmess", "vmess"),
    ("shadowsocks", "ss"),
    ("ss", "ss"),
    ("hysteria2", "hysteria2"),
    ("hy2", "hysteria2"),
)
SCHEMES = ("vless", "vmess", "ss", "hysteria2")
REGISTRY_VERSION = 1

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
SLUG_RE = re.compile(r"[^a-z0-9]+")
TAG_RE = re.compile(r"[^A-Za-z0-9]+")

SCHEME_PREFIX = {"vless": "vl", "vmess": "vm", "ss": "ss", "hysteria2": "hy"}


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Params:
    """Everything an engine needs to dial one node, derived from its URI."""

    scheme: str
    server: str
    port: int
    uuid: str = ""
    pbk: str = ""
    sid: str = ""
    sni: str = ""
    flow: str = ""
    fp: str = ""
    security: str = "none"
    transport: str = "tcp"
    path: str = ""
    host: str = ""
    service_name: str = ""
    alpn: tuple[str, ...] = ()
    method: str = ""
    password: str = ""
    cipher: str = ""
    alter_id: int = 0
    insecure: bool = False
    obfs: str = ""
    obfs_password: str = ""
    label: str = ""


def _b64(text):
    """Decode standard or URL-safe base64, with or without padding."""
    cleaned = text.strip().replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(cleaned, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise NodeError(f"base64 payload is invalid: {exc}") from None


def _b64_url(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _port(text, where):
    try:
        port = int(str(text))
    except (TypeError, ValueError):
        raise NodeError(f"{where}: port is not a number") from None
    if not 1 <= port <= 65535:
        raise NodeError(f"{where}: port {port} is out of range")
    return port


def _host_port(text, where):
    """Split ``host:port`` including bracketed IPv6."""
    text = text.strip()
    host, separator, port = text.rpartition(":")
    if not separator:
        raise NodeError(f"{where}: expected host:port")
    host = host.strip("[]")
    if not host:
        raise NodeError(f"{where}: invalid host {host!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.match(host):
            raise NodeError(f"{where}: invalid host {host!r}") from None
    return host, _port(port, where)


def _one(query, name, default=""):
    values = query.get(name)
    return values[0] if values else default


def _split(uri):
    scheme, separator, rest = uri.strip().partition("://")
    if not separator or not rest:
        raise NodeError(f"not a share link: {uri[:24]!r}")
    scheme = scheme.lower()
    if scheme == "hy2":
        scheme = "hysteria2"
    if scheme not in SCHEMES:
        raise NodeError(f"unsupported scheme {scheme!r}")
    return scheme, rest


def _split_main(rest):
    """Return ``(body, query_string, fragment_label)`` for a link tail."""
    main, _, fragment = rest.partition("#")
    body, _, query = main.partition("?")
    return body, parse_qs(query, keep_blank_values=True), unquote(fragment)


def _require_uuid(value, where):
    value = value.strip()
    if not UUID_RE.match(value):
        raise NodeError(f"{where}: uuid {value!r} is not a UUID")
    return value


@lru_cache(maxsize=2048)
def _parse_uri_cached(uri: str) -> Params:
    scheme, rest = _split(uri)
    if scheme == "vless":
        return _parse_vless(rest)
    if scheme == "vmess":
        return _parse_vmess(rest)
    if scheme == "ss":
        return _parse_ss(rest)
    return _parse_hysteria2(rest)


def parse_uri(uri):
    """Parse one share link into :class:`Params`."""
    if not isinstance(uri, str) or not uri.strip():
        raise NodeError("empty link")
    return _parse_uri_cached(uri)


def _parse_vless(rest):
    body, query, label = _split_main(rest)
    userinfo, at, host_part = body.rpartition("@")
    if not at:
        raise NodeError("vless: link has no user id")
    uuid = _require_uuid(userinfo, "vless")
    server, port = _host_port(host_part, "vless")

    transport = _one(query, "type", "tcp").lower()
    if transport in ("xhttp", "splithttp"):
        raise NodeError("xhttp transport needs the xray engine, not sing-box")
    if transport not in ("tcp", "ws", "grpc", "httpupgrade"):
        raise NodeError(f"vless: unsupported transport {transport!r}")

    security = _one(query, "security", "none").lower()
    if security not in ("none", "tls", "reality"):
        raise NodeError(f"vless: unsupported security {security!r}")

    pbk = _one(query, "pbk")
    sid = _one(query, "sid")
    sni = _one(query, "sni") or _one(query, "host")
    if security == "reality" and not pbk:
        raise NodeError("vless: reality link has no public key (pbk)")
    if sid and not re.fullmatch(r"[0-9a-fA-F]*", sid):
        raise NodeError("vless: short id must be hex")

    alpn = tuple(
        item for item in (part.strip() for part in _one(query, "alpn").split(",")) if item
    )
    flow = _one(query, "flow")
    if flow and transport != "tcp":
        flow = ""  # vision is a tcp-only mode; keep the link dialable
    return Params(
        scheme="vless",
        server=server,
        port=port,
        uuid=uuid,
        pbk=pbk,
        sid=sid,
        sni=sni,
        flow=flow,
        fp=_one(query, "fp", "chrome" if security == "reality" else ""),
        security=security,
        transport=transport,
        path=unquote(_one(query, "path")),
        host=_one(query, "host"),
        service_name=unquote(_one(query, "serviceName")),
        alpn=alpn,
        label=label,
    )


def _parse_vmess(rest):
    body, query, label = _split_main(rest)
    if "@" in body:
        userinfo, _, host_part = body.rpartition("@")
        uuid = _require_uuid(userinfo, "vmess")
        server, port = _host_port(host_part, "vmess")
        transport = _one(query, "type", _one(query, "net", "tcp")).lower()
        tls = _one(query, "security", _one(query, "tls", "none")).lower()
        security = "tls" if tls in ("tls", "reality") else "none"
        norm_transport = (
            "ws"
            if transport in ("ws", "websocket")
            else transport if transport in ("grpc", "httpupgrade") else "tcp"
        )
        return Params(
            scheme="vmess",
            server=server,
            port=port,
            uuid=uuid,
            sni=_one(query, "sni") or _one(query, "host"),
            host=_one(query, "host"),
            path=unquote(_one(query, "path")),
            service_name=unquote(_one(query, "serviceName")),
            security=security,
            transport=norm_transport,
            cipher=_one(query, "scy", "auto"),
            alter_id=int(_one(query, "aid", "0") or 0),
            label=label,
        )

    try:
        data = json.loads(_b64(body).decode("utf-8", "strict"))
    except (NodeError, ValueError, UnicodeDecodeError):
        raise NodeError("vmess: payload is neither base64 JSON nor a vmess URI") from None
    if not isinstance(data, dict):
        raise NodeError("vmess: payload is not an object")
    try:
        server = str(data["add"]).strip()
        port_value = data["port"]
        uuid = _require_uuid(str(data["id"]), "vmess")
    except KeyError as exc:
        raise NodeError(f"vmess: payload is missing {exc.args[0]!r}") from None

    transport = str(data.get("net") or "tcp").lower()
    tls = str(data.get("tls") or "none").lower()
    headers = {
        str(key).lower(): str(value)
        for key, value in (data.get("headers") or {}).items()
        if value
    }
    host = str(data.get("host") or headers.get("host") or "")
    norm_transport = (
        "ws"
        if transport in ("ws", "websocket")
        else transport if transport in ("grpc", "httpupgrade") else "tcp"
    )
    return Params(
        scheme="vmess",
        server=server,
        port=_port(port_value, "vmess"),
        uuid=uuid,
        sni=str(data.get("sni") or ""),
        host=host,
        path=str(data.get("path") or ""),
        service_name=str(data.get("serviceName") or data.get("path") or ""),
        security="tls" if tls in ("tls", "reality") else "none",
        transport=norm_transport,
        cipher=str(data.get("scy") or "auto"),
        alter_id=int(data.get("aid") or 0),
        label=str(data.get("ps") or label),
    )


def _ss_credentials(userinfo):
    """``method:password`` from either plain or base64 user info."""
    text = unquote(userinfo)
    if ":" in text:
        method, _, password = text.partition(":")
    else:
        try:
            decoded = _b64(text).decode("utf-8")
        except (NodeError, UnicodeDecodeError):
            raise NodeError("ss: credentials are not readable") from None
        method, _, password = decoded.partition(":")
    method, password = method.strip(), password.strip()
    if not method or not password:
        raise NodeError("ss: link has no method or password")
    if ":" in password:
        raise NodeError("ss: password contains a colon; rebuild the link in SIP002 form")
    return method, password


def _parse_ss(rest):
    body, query, label = _split_main(rest)
    if _one(query, "plugin"):
        raise NodeError("ss: plugin links are not supported yet")
    if "@" in body:
        userinfo, _, host_part = body.rpartition("@")
        method, password = _ss_credentials(userinfo)
    else:
        try:
            decoded = _b64(body).decode("utf-8")
        except (NodeError, UnicodeDecodeError):
            raise NodeError("ss: legacy payload is not readable") from None
        credentials, at, host_part = decoded.rpartition("@")
        if not at:
            raise NodeError("ss: legacy payload has no host")
        method, _, password = credentials.partition(":")
        method, password = method.strip(), password.strip()
        if not method or not password:
            raise NodeError("ss: link has no method or password")
    server, port = _host_port(host_part, "ss")
    return Params(
        scheme="ss",
        server=server,
        port=port,
        method=method,
        password=password,
        label=label,
    )


def _parse_hysteria2(rest):
    body, query, label = _split_main(rest)
    password, at, host_part = body.rpartition("@")
    if not at:
        # hysteria2 allows "host:port" with the password in the query
        host_part, password = body, _one(query, "password")
    if not password:
        raise NodeError("hysteria2: link has no password")
    server, port = _host_port(host_part, "hysteria2")
    insecure = _one(query, "insecure").lower() in ("1", "true", "yes")
    obfs = _one(query, "obfs").lower()
    obfs_password = unquote(_one(query, "obfs-password"))
    return Params(
        scheme="hysteria2",
        server=server,
        port=port,
        password=unquote(password),
        sni=_one(query, "sni") or _one(query, "peer"),
        insecure=insecure,
        obfs=obfs,
        obfs_password=obfs_password,
        label=label,
    )


# --------------------------------------------------------------------------- #
# Identity
# --------------------------------------------------------------------------- #


def fingerprint(params):
    """Stable identity of a connection definition.

    Transport and path are part of it on purpose: panels routinely publish the
    same server and uuid over two transports, and collapsing them would drop a
    working alternative.
    """
    if params.scheme == "vless":
        parts = (
            "vless",
            params.server,
            params.port,
            params.uuid,
            params.pbk,
            params.sid,
            params.sni,
            params.transport,
            params.path,
            params.security,
        )
    elif params.scheme == "vmess":
        parts = (
            "vmess",
            params.server,
            params.port,
            params.uuid,
            params.transport,
            params.path,
            params.host,
            params.sni,
            params.security,
        )
    elif params.scheme == "ss":
        parts = ("ss", params.server, params.port, params.method, params.password)
    else:
        parts = ("hysteria2", params.server, params.port, params.password, params.sni)
    digest = hashlib.sha256("|".join(str(part) for part in parts).encode())
    return digest.hexdigest()[:16]


def tag_for(node):
    """Engine outbound tag. Deterministic, so selectors keep working."""
    return "n_" + TAG_RE.sub("_", node.id).strip("_")


def _slug(text):
    return SLUG_RE.sub("-", str(text).lower()).strip("-") or "node"


def _default_label(params):
    if params.label:
        return params.label
    return f"{params.server}:{params.port}"


def _candidate_id(params, label):
    prefix = SCHEME_PREFIX[params.scheme]
    if params.scheme in ("ss", "hysteria2") and label:
        return f"{prefix}-{_slug(label)}"
    return f"{prefix}-{_slug(params.server)}"


# --------------------------------------------------------------------------- #
# Node
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Node:
    """Inventory record. Immutable: a URI change makes a new node."""

    id: str
    uri: str
    fingerprint: str
    tier: str
    label: str
    source: str = ""
    added_at: float = 0.0
    enabled: bool = True

    @property
    def params(self):
        return parse_uri(self.uri)

    @property
    def scheme(self):
        return self.params.scheme

    @property
    def server(self):
        return self.params.server

    @property
    def port(self):
        return self.params.port

    @property
    def tag(self):
        return tag_for(self)

    def to_dict(self):
        return {
            "id": self.id,
            "uri": self.uri,
            "fingerprint": self.fingerprint,
            "tier": self.tier,
            "label": self.label,
            "source": self.source,
            "added_at": self.added_at,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data):
        try:
            node = cls(
                id=str(data["id"]),
                uri=str(data["uri"]),
                fingerprint=str(data["fingerprint"]),
                tier=str(data.get("tier") or "custom"),
                label=str(data.get("label") or data["id"]),
                source=str(data.get("source") or ""),
                added_at=float(data.get("added_at") or 0.0),
                enabled=bool(data.get("enabled", True)),
            )
        except KeyError as exc:
            raise StateError(f"nodes.json entry is missing {exc.args[0]!r}") from None
        if node.tier not in TIERS:
            node = replace(node, tier="custom")
        return node


def make_node(uri, *, tier="custom", label=None, source="", existing=(), now=None):
    """Build a node, choosing a unique readable id."""
    params = parse_uri(uri)
    if tier not in TIERS:
        raise NodeError(f"unknown tier {tier!r}; expected one of {', '.join(TIERS)}")
    resolved = label or _default_label(params)
    base = _candidate_id(params, resolved)
    taken = set(existing)
    identifier, counter = base, 1
    while identifier in taken:
        counter += 1
        identifier = f"{base}-{counter}"
    return Node(
        id=identifier,
        uri=uri.strip(),
        fingerprint=fingerprint(params),
        tier=tier,
        label=resolved,
        source=source,
        added_at=time.time() if now is None else now,
        enabled=True,
    )


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #


class ImportReport:
    """What an import actually did, so a dry run reads like a real one."""

    def __init__(self):
        self.added = []
        self.duplicates = 0
        self.skipped = {}

    def skip(self, reason):
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def as_dict(self):
        return {
            "added": [node.id for node in self.added],
            "added_count": len(self.added),
            "duplicates": self.duplicates,
            "skipped": dict(self.skipped),
            "skipped_count": sum(self.skipped.values()),
        }


def _tier_from_zone(zone):
    zone = str(zone or "").lower()
    if zone.startswith("premium"):
        return "premium"
    if zone.startswith("free"):
        return "free"
    if "recommend" in zone:
        return "recommend"
    return "custom"


def _label_from_entry(entry):
    for key in ("ps", "name", "label", "city_name"):
        value = entry.get(key)
        if value:
            return str(value)
    country = entry.get("country") or entry.get("country_name")
    server = entry.get("server") or entry.get("add")
    if country and server:
        return f"{country} {server}"
    return None


def _normalise(name):
    """``VLES-REALITY``, ``vless reality`` and ``vless_reality`` are one name."""
    return re.sub(r"[^a-z0-9]+", "_", str(name).lower()).strip("_")


def sections(payload):
    """Yield ``(section, scheme, entries)`` for every recognised section.

    Underscores, hyphens and spaces are equivalent, and ``shadowsocks`` is the
    same section as ``ss``. Works for a merged inventory, a panel export, or a
    hand-written file.
    """
    if not isinstance(payload, dict):
        return []
    present = {}
    for raw in payload:
        present.setdefault(_normalise(raw), raw)
    found = []
    for name, scheme in SECTION_ORDER:
        raw = present.get(name)
        if raw is None:
            continue
        entries = payload[raw]
        if isinstance(entries, list):
            found.append((name, scheme, entries))
    return found


class Registry:
    """The ``nodes.json`` inventory."""

    def __init__(self, path):
        self.path = Path(path)
        self.version = REGISTRY_VERSION
        self.updated_at = 0.0
        self._nodes = {}
        self._by_fp = {}

    # -- loading ------------------------------------------------------------

    def load(self):
        payload = read_json(self.path, None)
        if payload is None:
            self._nodes = {}
            self._by_fp = {}
            return self
        if isinstance(payload, dict) and isinstance(payload.get("nodes"), list):
            entries = payload["nodes"]
            self.updated_at = float(payload.get("updated_at") or 0.0)
        elif isinstance(payload, list):
            entries = payload
        else:
            raise StateError(
                f"{self.path} is not a node registry; expected an object with a nodes list"
            )
        nodes, by_fp = {}, {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise StateError(f"{self.path} contains a non-object entry")
            node = Node.from_dict(entry)
            if node.id in nodes:
                raise StateError(f"{self.path} contains two nodes with id {node.id!r}")
            if node.fingerprint in by_fp:
                continue  # a duplicate entry cannot make the inventory inconsistent
            by_fp[node.fingerprint] = node
            nodes[node.id] = node
        self._nodes = nodes
        self._by_fp = by_fp
        return self

    def save(self):
        self.updated_at = time.time()
        payload = {
            "version": REGISTRY_VERSION,
            "updated_at": self.updated_at,
            "nodes": [node.to_dict() for node in self._nodes.values()],
        }
        write_atomic(self.path, json.dumps(payload, indent=1) + "\n")
        return self

    # -- reading ------------------------------------------------------------

    def nodes(self):
        return list(self._nodes.values())

    def ids(self):
        return set(self._nodes)

    def get(self, node_id):
        try:
            return self._nodes[node_id]
        except KeyError:
            raise UnknownNode(f"no node with id {node_id!r}") from None

    def by_fingerprint(self, value):
        return self._by_fp.get(value)

    def assigned(self, node_id):
        return node_id in self._nodes

    # -- writing ------------------------------------------------------------

    def add_uri(self, uri, *, tier="custom", label=None, source="", enabled=True):
        """Add one link. Returns ``(node, created)``; duplicates are returned as-is."""
        params = parse_uri(uri)
        digest = fingerprint(params)
        existing = self.by_fingerprint(digest)
        if existing is not None:
            return existing, False
        node = make_node(
            uri,
            tier=tier,
            label=label,
            source=source,
            existing=self.ids(),
        )
        if not enabled:
            node = replace(node, enabled=False)
        self._nodes[node.id] = node
        self._by_fp[node.fingerprint] = node
        return node, True

    def set_enabled(self, node_id, enabled):
        node = self.get(node_id)
        updated = replace(node, enabled=bool(enabled))
        self._nodes[node_id] = updated
        self._by_fp[updated.fingerprint] = updated
        return updated

    def remove(self, node_id):
        node = self.get(node_id)
        del self._nodes[node_id]
        self._by_fp.pop(node.fingerprint, None)
        return node

    def prune(self, *, disabled_only=False, older_than=None, now=None):
        now = time.time() if now is None else now
        gone = []
        for node_id, node in list(self._nodes.items()):
            if disabled_only and node.enabled:
                continue
            if older_than is not None and now - node.added_at < older_than:
                continue
            removed = self._nodes.pop(node_id)
            self._by_fp.pop(removed.fingerprint, None)
            gone.append(removed)
        return gone

    # -- imports ------------------------------------------------------------

    def import_text(self, text, *, source="", dry_run=False):
        report = ImportReport()
        lines = [line.strip() for line in str(text).splitlines()]
        body = "\n".join(line for line in lines if line and not line.startswith("#"))
        if body and "://" not in body:
            try:
                decoded = _b64(body).decode("utf-8")
            except (NodeError, UnicodeDecodeError):
                decoded = ""
            if "://" in decoded:
                body = decoded
        for line in body.splitlines():
            line = line.strip()
            if not line or "://" not in line:
                continue
            self._import_one(line, report, source=source, tier="custom", label=None, dry_run=dry_run)
        return report

    def import_payload(self, payload, *, source="", dry_run=False):
        """Import any of: registry JSON, panel export, ss list, link list, text."""
        report = ImportReport()
        if isinstance(payload, str):
            return self.import_text(payload, source=source, dry_run=dry_run)

        if isinstance(payload, dict) and isinstance(payload.get("nodes"), list):
            for entry in payload["nodes"]:
                if not isinstance(entry, dict):
                    report.skip("registry entry is not an object")
                    continue
                declared = _normalise(entry.get("protocol") or entry.get("scheme") or "")
                uri = entry.get("uri")
                tier = str(entry.get("tier") or "custom")
                if not uri and (declared in ("ss", "shadowsocks") or _ss_fields(entry)):
                    # A hand-written list may carry credentials instead of a link.
                    try:
                        uri = _ss_uri(entry)
                    except StateError:
                        uri = None
                    tier = "ss"
                if not uri:
                    report.skip("registry entry without uri")
                    continue
                self._import_one(
                    uri,
                    report,
                    source=source or str(entry.get("source") or ""),
                    tier=tier,
                    label=entry.get("label") or _label_from_entry(entry),
                    dry_run=dry_run,
                )
            return report

        if isinstance(payload, dict):
            found = sections(payload)
            if found:
                for name, scheme, entries in found:
                    for entry in entries:
                        if not isinstance(entry, dict):
                            report.skip(f"{name}: entry is not an object")
                            continue
                        declared = _normalise(
                            entry.get("protocol") or entry.get("scheme") or ""
                        )
                        if declared in ("ss", "shadowsocks"):
                            scheme = "ss"
                        elif declared in ("vless", "reality", "xhttp", "vmess"):
                            scheme = "vmess" if declared == "vmess" else "vless"
                        zone = entry.get("zone") or entry.get("tag") or ""
                        tier = "ss" if scheme == "ss" else _tier_from_zone(zone)
                        label = _label_from_entry(entry)
                        uri = entry.get("uri")
                        if not uri and scheme == "ss":
                            uri = _ss_uri(entry)
                        if not uri:
                            report.skip(f"{name}: entry without uri")
                            continue
                        self._import_one(
                            uri,
                            report,
                            source=source,
                            tier=tier,
                            label=label,
                            dry_run=dry_run,
                        )
                return report
            if "uri" in payload:
                self._import_one(
                    payload["uri"],
                    report,
                    source=source,
                    tier=str(payload.get("tier") or "custom"),
                    label=payload.get("label"),
                    dry_run=dry_run,
                )
                return report
            raise StateError("unrecognised import payload")

        if isinstance(payload, list):
            for entry in payload:
                if isinstance(entry, str):
                    self._import_one(entry, report, source=source, tier="custom", label=None, dry_run=dry_run)
                    continue
                if not isinstance(entry, dict):
                    report.skip("entry is not a link or object")
                    continue
                uri = entry.get("uri")
                schedule = str(entry.get("protocol") or entry.get("scheme") or "")
                if not schedule and "method" in entry and "password" in entry:
                    schedule = "ss"
                if not uri and schedule == "ss":
                    uri = _ss_uri(entry)
                if not uri:
                    report.skip("entry without uri")
                    continue
                tier = str(entry.get("tier") or ("ss" if schedule == "ss" else "custom"))
                self._import_one(
                    uri,
                    report,
                    source=source,
                    tier=tier,
                    label=entry.get("label") or _label_from_entry(entry),
                    dry_run=dry_run,
                )
            return report

        raise StateError("unrecognised import payload")

    def _import_one(self, uri, report, *, source, tier, label, dry_run):
        try:
            params = parse_uri(uri)
        except NodeError as exc:
            report.skip(str(exc))
            return None
        if self.by_fingerprint(fingerprint(params)) is not None:
            report.duplicates += 1
            return None
        if dry_run:
            node = make_node(
                uri,
                tier=tier if tier in TIERS else "custom",
                label=label,
                source=source,
                existing=self.ids(),
            )
            report.added.append(node)
            return node
        node, created = self.add_uri(uri, tier=tier, label=label, source=source)
        if created:
            report.added.append(node)
        else:
            report.duplicates += 1
        return node if created else None


def _ss_fields(entry):
    """True when the entry carries everything needed to build an ss link."""
    return all(entry.get(key) for key in ("server", "port", "method", "password"))


def _ss_uri(entry):
    """Rebuild a canonical SIP002 link from an ``ss_embedded.json`` entry."""
    try:
        method = str(entry["method"]).strip()
        password = str(entry["password"]).strip()
        server = str(entry["server"]).strip()
        port = _port(entry["port"], "ss")
    except KeyError as exc:
        raise StateError(f"shadowsocks entry is missing {exc.args[0]!r}") from None
    userinfo = _b64_url(f"{method}:{password}")
    name = entry.get("name") or entry.get("label") or f"{server}:{port}"
    return f"ss://{userinfo}@{server}:{port}#{unquote(str(name)).replace(' ', '_')}"
