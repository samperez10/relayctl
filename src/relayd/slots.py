"""Slot table: which public port reaches which node, and what replaces it.

The table is the only place assignments change. Nothing else writes
``state.slots``, which is what keeps a 100-port relay from drifting into two
sources of truth.

Policy worth knowing:

* A public port is 4001-4100, the engine's private SOCKS ports are 4101-4200.
* Swapping to a node of another tier needs ``force``: an SS exit and a Reality
  exit differ in ASN, which an account can notice.
* ``pinned`` only stops the monitor from promoting the slot away. A human
  swapping it by hand is always allowed.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import time

from .errors import PortConflict, SlotError, StateError, UnknownNode
from .state import Slot

MIN_PORT = 1024
PUBLIC_LOW, PUBLIC_HIGH = 4001, 4100
SOCKS_LOW, SOCKS_HIGH = 4101, 4200


@dataclass(frozen=True, slots=True)
class Swap:
    """One reassignment, as applied."""

    port: int
    bind_ip: str
    old_id: str
    new_id: str

    def as_dict(self):
        return {
            "port": self.port,
            "bind_ip": self.bind_ip,
            "old": self.old_id,
            "new": self.new_id,
        }


def _network(host):
    """A /16 for IPv4, /48 for IPv6, or the host itself — used to spread slots."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host.lower()
    if address.version == 4:
        return ".".join(str(address).split(".")[:2]) + ".0.0/16"
    return ":".join(address.exploded.split(":")[:3]) + "::/48"


class SlotTable:
    """Assignment policy over one :class:`~relayd.state.State`."""

    def __init__(self, state, registry, stats, settings=None):
        self.state = state
        self.registry = registry
        self.stats = stats
        self.settings = settings or state.settings

    # -- reading ------------------------------------------------------------

    def slots(self):
        return sorted(self.state.slots, key=lambda slot: (slot.port, slot.bind_ip))

    def find(self, port, bind_ip=None):
        return self.state.find(port, bind_ip)

    def require(self, port, bind_ip=None):
        slot = self.find(port, bind_ip)
        if slot is None:
            where = f"{bind_ip}:{port}" if bind_ip else str(port)
            raise SlotError(f"no slot on port {where}")
        return slot

    def used_socks(self):
        return {slot.socks_port for slot in self.state.slots}

    def allocate_socks(self):
        taken = self.used_socks()
        for port in range(SOCKS_LOW, SOCKS_HIGH + 1):
            if port not in taken:
                return port
        raise SlotError(
            f"all engine ports {SOCKS_LOW}-{SOCKS_HIGH} are assigned; "
            "remove a slot before adding another"
        )

    def free_public(self, *, base=PUBLIC_LOW):
        taken = {slot.port for slot in self.state.slots}
        for port in range(max(base, PUBLIC_LOW), PUBLIC_HIGH + 1):
            if port not in taken:
                return port
        raise SlotError(f"all public ports {PUBLIC_LOW}-{PUBLIC_HIGH} are assigned")

    # -- scoring ------------------------------------------------------------

    def peer_networks(self, *, bind_ip=None):
        """Count how many assigned slots share each /16 (or /48) on ``bind_ip``."""
        target = bind_ip or self.settings.bind_ip
        counts = {}
        by_node = {}
        for slot in self.state.slots:
            if slot.bind_ip != target:
                continue
            net = _network(self.registry.get(slot.node_id).server)
            counts[net] = counts.get(net, 0) + 1
            by_node[slot.node_id] = net
        return counts, by_node

    def score(self, node, *, bind_ip=None, _peers=None, _now=None):
        """Higher is better. Quarantined nodes are excluded by ``rank``."""
        health = self.stats.health(node.fingerprint)
        now = time.time() if _now is None else _now
        if health.quarantined(now):
            return -1000.0
        if health.latency_ms is None:
            return 0.0
        value = 100.0 - min(health.latency_ms, 20000.0) / 100.0
        if health.latency_ms <= 3000:
            value += 5.0
        if health.last_ok is not None and now - health.last_ok > 900:
            value -= 20.0
        if health.chain_ok is False:
            value -= 40.0
        address = _network(node.server)
        if _peers is not None:
            counts, by_node = _peers
            own = 1 if by_node.get(node.id) == address else 0
            if counts.get(address, 0) > own:
                value -= 25.0
        else:
            target = bind_ip or self.settings.bind_ip
            peers = {
                _network(self.registry.get(slot.node_id).server)
                for slot in self.state.slots
                if slot.node_id != node.id and slot.bind_ip == target
            }
            if address in peers:
                value -= 25.0
        return value

    def rank(self, *, tier=None, exclude=(), bind_ip=None, limit=None):
        skipped = set(exclude)
        now = time.time()
        peers = self.peer_networks(bind_ip=bind_ip)
        candidates = []
        for node in self.registry.nodes():
            if not node.enabled or node.id in skipped:
                continue
            if tier is not None and node.tier != tier:
                continue
            if self.stats.health(node.fingerprint).quarantined(now):
                continue
            candidates.append(node)
        scores = {
            node.id: self.score(node, bind_ip=bind_ip, _peers=peers, _now=now)
            for node in candidates
        }
        candidates.sort(key=lambda node: (-scores[node.id], node.label.lower()))
        return candidates if limit is None else candidates[:limit]

    # -- writing ------------------------------------------------------------

    def add(self, port, node_id, *, bind_ip=None, pinned=False):
        bind_ip = bind_ip or self.settings.bind_ip
        if not isinstance(port, int) or port < MIN_PORT or port > 65535:
            raise SlotError(f"port {port!r} is outside the allowed range")
        if not PUBLIC_LOW <= port <= PUBLIC_HIGH:
            raise SlotError(
                f"public ports are {PUBLIC_LOW}-{PUBLIC_HIGH}; {port} is outside that block"
            )
        if not isinstance(bind_ip, str) or not bind_ip.strip():
            raise SlotError("bind address is required")
        node = self.registry.get(node_id)
        if not node.enabled:
            raise SlotError(
                f"node {node.id} is disabled; probe it and enable it before assigning"
            )
        if self.find(port, bind_ip) is not None:
            raise PortConflict(f"{bind_ip}:{port} already has a slot")
        slot_port = self.allocate_socks()
        slot = _slot(port, slot_port, node.id, bind_ip, pinned)
        self.state.slots.append(slot)
        return slot

    def remove(self, port, bind_ip=None):
        slot = self.require(port, bind_ip)
        self.state.slots.remove(slot)
        return slot

    def swap(self, port, node_id, *, bind_ip=None, force=False):
        slot = self.require(port, bind_ip)
        node = self.registry.get(node_id)
        if not node.enabled:
            raise SlotError(
                f"node {node.id} is disabled; probe it and enable it before assigning"
            )
        current = self.registry.get(slot.node_id)
        if node.id == current.id:
            return Swap(port=slot.port, bind_ip=slot.bind_ip, old_id=current.id, new_id=node.id)
        if node.tier != current.tier and not force:
            raise SlotError(
                f"{node.id} is tier {node.tier}, the slot runs {current.tier}; "
                "pass force to cross tiers"
            )
        slot.node_id = node.id
        return Swap(port=slot.port, bind_ip=slot.bind_ip, old_id=current.id, new_id=node.id)

    def pin(self, port, pinned=True, bind_ip=None):
        """Pin or unpin a slot. A pinned slot is never auto-promoted."""
        slot = self.require(port, bind_ip)
        slot.pinned = bool(pinned)
        return slot

    def promote(self, slot):
        """Best same-tier replacement for a failing slot, or ``None``."""
        current = self.registry.get(slot.node_id)
        candidates = self.rank(tier=current.tier, exclude={current.id}, bind_ip=slot.bind_ip)
        if not candidates:
            return None
        best = candidates[0]
        if self.score(best, bind_ip=slot.bind_ip) <= self.score(
            current, bind_ip=slot.bind_ip
        ):
            return None
        return self.swap(slot.port, best.id, bind_ip=slot.bind_ip, force=True)

    # -- validation ---------------------------------------------------------

    def validate(self):
        """Reject a state that could not be served: duplicate ports, bad ranges."""
        seen = set()
        socks = set()
        for slot in self.state.slots:
            if slot.key in seen:
                raise StateError(
                    f"slot {slot.bind_ip}:{slot.port} is assigned twice"
                )
            seen.add(slot.key)
            if not PUBLIC_LOW <= slot.port <= PUBLIC_HIGH:
                raise StateError(f"slot port {slot.port} is outside {PUBLIC_LOW}-{PUBLIC_HIGH}")
            if not SOCKS_LOW <= slot.socks_port <= SOCKS_HIGH:
                raise StateError(
                    f"slot {slot.port} points at engine port {slot.socks_port}, "
                    f"outside {SOCKS_LOW}-{SOCKS_HIGH}"
                )
            if slot.socks_port in socks:
                raise StateError(
                    f"engine port {slot.socks_port} is shared by two slots"
                )
            socks.add(slot.socks_port)
            try:
                self.registry.get(slot.node_id)
            except UnknownNode:
                raise StateError(
                    f"slot {slot.port} points at node {slot.node_id!r}, which is not in nodes.json"
                ) from None
        return self


def _slot(port, socks_port, node_id, bind_ip, pinned):
    return Slot(
        port=port,
        socks_port=socks_port,
        node_id=node_id,
        bind_ip=bind_ip,
        pinned=bool(pinned),
        created_at=time.time(),
    )
