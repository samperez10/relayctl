"""Daemon service: the one place that owns inventory, assignments and processes.

Everything mutating goes through this object, which is what keeps the slot
table single-writer. Read-only paths (export, firewall) also live here so the
CLI and the menu cannot drift apart.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import random
import re
import shutil
import time
from pathlib import Path

from urllib.parse import urlsplit

from . import VERSION
from .engines.singbox import SingboxEngine
from .credentials import CredentialStore
from .errors import EngineError, FrontError, RelayError, SlotError, StateError
from .front import Credential, Front, Limits
from .front_rust import RustFront
from .metrics import UsageTracker
from .nodes import Registry
from .prober import canary as canary_probe
from .prober import chain as chain_probe
from .prober import exit_ip, liveness
from .slots import PUBLIC_HIGH, PUBLIC_LOW, SOCKS_HIGH, SOCKS_LOW, SlotTable
from .state import AllowEntry, Settings, State, StateStore, StatsStore

LOG = logging.getLogger("relayd")
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
WATCHDOG_INTERVAL = 10.0
WATCHDOG_MAX = 60.0


def _proc_rss_mb(pid):
    if not pid:
        return None
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return round(int(parts[1]) / 1024.0, 1)
                except ValueError:
                    return None
    return None


def _proc_fds(pid):
    if not pid:
        return None
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


class Service:
    def __init__(
        self,
        root,
        *,
        binary="sing-box",
        front_binary=None,
        api_port=None,
        username=None,
        password=None,
        legacy_password=None,
        limits=None,
        auth_grace=None,
    ):
        self.root = Path(root)
        self.binary = str(binary)
        self.front_binary = front_binary
        self.api_port = api_port
        self._username = username
        self._password = password
        self._legacy_password = legacy_password
        self._auth_grace = auth_grace
        self.limits = limits
        self.registry = Registry(self.root / "nodes.json")
        self.store = StateStore(self.root / "state.json")
        self.stats = StatsStore(self.root / "stats.json")
        self.credentials = CredentialStore(self.root / "credentials.json")
        self.usage_tracker = UsageTracker(self.root / "usage.json")
        self.state = State()
        self.settings = self.state.settings
        self.table = None
        self.engine = None
        self.front = None
        self._engine_ids = set()
        self._lock = asyncio.Lock()
        self._probe_lock = asyncio.Lock()
        self._monitor = None
        self._watchdog = None
        self._metrics = None
        self._restarting = False
        self._started = 0.0
        self._last_chain = 0.0
        self._swaps = []
        self._rounds = 0

    # -- lifecycle ----------------------------------------------------------

    async def start(self):
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.registry.load()
        self.state = self.store.load()
        self.settings = self.state.settings
        self.stats.load()
        self.credentials.load()
        self.usage_tracker.load()
        if self.api_port:
            self.settings.api_port = int(self.api_port)
        if self._auth_grace is not None:
            self.settings.auth_grace = int(self._auth_grace)
        if self._username:
            with self.credentials.locked():
                self.credentials.set_username(self._username)
                self.credentials.save()
        self.table = SlotTable(self.state, self.registry, self.stats, self.settings)
        self.table.validate()
        self.stats.prune(node.fingerprint for node in self.registry.nodes())
        self._seed_credentials()
        self.engine = SingboxEngine(
            self.binary,
            self.root / "engine.json",
            api_port=self.settings.api_port,
            log_path=self.root / "engine.log",
        )
        self.front = await self._init_front()
        self._sync_allowlist()
        await self._apply_engine(initial=True)
        self._started = time.time()
        self._monitor = asyncio.create_task(self._monitor_loop(), name="relayd-monitor")
        self._watchdog = asyncio.create_task(self._watchdog_loop(), name="relayd-watchdog")
        self._metrics = asyncio.create_task(self._metrics_loop(), name="relayd-metrics")
        LOG.warning(
            "relayd %s: %d slots, %d nodes in the engine, engine api :%d, front=%s",
            VERSION,
            len(self.state.slots),
            len(self._engine_ids),
            self.settings.api_port,
            getattr(self.front, "kind", "python"),
        )
        return self

    async def _init_front(self):
        spec = self.front_binary
        if spec is None:
            spec = os.environ.get("RELAYD_FRONT_BINARY")
        if spec == "python":
            return Front(self._limits(), on_tunnel=self._tunnel)
        candidate = None
        if spec:
            candidate = spec
        else:
            candidate = shutil.which("relayd-front")
        if candidate:
            rust_front = RustFront(
                candidate,
                self.root / "front.sock",
                self._limits(),
                log_path=self.root / "front.log",
                on_tunnel=self._tunnel,
            )
            try:
                await rust_front.start()
                return rust_front
            except FrontError as exc:
                LOG.warning(
                    "relayd-front (%s) unavailable (%s); falling back to Python front",
                    candidate,
                    exc,
                )
        return Front(self._limits(), on_tunnel=self._tunnel)

    async def stop(self):
        for attribute in ("_metrics", "_watchdog", "_monitor"):
            task = getattr(self, attribute)
            setattr(self, attribute, None)
            if task is None:
                continue
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        if self.front is not None:
            with contextlib.suppress(Exception):
                if isinstance(self.front, RustFront):
                    await self.front.refresh_stats()
                self.usage_tracker.sample(self.front.port_metrics())
            await self.front.drain(2.0)
            await self.front.stop()
        if self.engine is not None:
            await self.engine.stop()
        self._save_stats()
        self.usage_tracker.save()
        LOG.warning("relayd stopped")

    async def reload(self):
        """Handle SIGHUP: re-apply engine configuration and rebind listeners."""
        LOG.warning("received SIGHUP; reloading engine and listeners")
        await self._apply_engine()
        return {
            "running": bool(self.engine and self.engine.running),
            "outbounds": len(self._engine_ids),
        }

    def _limits(self):
        settings = self.settings
        if self.limits is not None:
            return self.limits
        return Limits(
            global_cap=settings.global_cap,
            per_slot_cap=settings.per_slot_cap,
            dial=min(6.0, settings.timeout),
            header=settings.timeout,
        )

    def _seed_credentials(self):
        """Give every assigned port a secret, and honour a shared/legacy one.

        A password passed as ``--password`` means "one shared secret for every
        port" (an explicit, weaker choice). A password inherited from the old
        install is only accepted for the grace window, so the running client
        survives while its lines are replaced.
        """
        ports = [slot.port for slot in self.state.slots]
        if not ports:
            return
        grace = self.settings.auth_grace
        with self.credentials.locked():
            changed = False
            if self._password:
                unconfigured = [
                    port for port in ports if not self.credentials.configured(port)
                ]
                if unconfigured:
                    self.credentials.apply_shared(self._password, unconfigured, grace=grace)
                    changed = True
            for port in ports:
                if not self.credentials.configured(port):
                    self.credentials.ensure(port)
                    changed = True
            if self._legacy_password:
                if self.credentials.adopt_legacy(self._legacy_password, grace=grace):
                    changed = True
            if changed:
                self.credentials.save()
        if self.credentials.legacy_active():
            LOG.warning(
                "the previous shared password is accepted for %ss; replace the app's "
                "lines with `relayctl export` before it expires",
                self.settings.auth_grace,
            )

    def _credential(self, slot):
        entry = self.credentials.secret(slot.port)
        now = time.time()
        passwords = []
        expiring = []
        if entry.password:
            passwords.append(entry.password)
        if entry.previous and now < entry.previous_until:
            expiring.append((entry.previous, entry.previous_until))
        if self.credentials.legacy_active(now):
            expiring.append((self.credentials.legacy_password, self.credentials.legacy_until))
        loopback = slot.bind_ip in LOOPBACK or slot.bind_ip.startswith("127.")
        return Credential(
            self.credentials.username,
            passwords,
            anonymous=loopback and not passwords and not expiring,
            expiring=expiring,
        )

    def _ports_by_socks(self):
        return {int(slot.socks_port): int(slot.port) for slot in self.state.slots}

    @staticmethod
    def _probe_host_for(bind_ip):
        return "127.0.0.1" if bind_ip in ("0.0.0.0", "::", "") else bind_ip

    # -- engine and front reconciliation ------------------------------------

    def _select_nodes(self, extra=()):
        assigned = {slot.node_id for slot in self.state.slots}
        wanted = set(extra) | assigned
        now = time.time()
        peers = self.table.peer_networks()

        nodes = [node for node in self.registry.nodes() if node.enabled]
        scores = {
            node.id: self.table.score(node, _peers=peers, _now=now) for node in nodes
        }
        nodes.sort(
            key=lambda node: (
                0 if node.id in wanted else 1,
                -scores[node.id],
                node.label.lower(),
            )
        )
        limit = max(self.settings.max_outbounds, len(wanted))
        return nodes[:limit]

    async def _apply_engine(self, *, initial=False, extra=()):
        async with self._lock:
            await self._apply_engine_locked(initial=initial, extra=extra)

    async def _apply_engine_locked(self, *, initial=False, extra=()):
        nodes = self._select_nodes(extra)
        if not nodes:
            await self.engine.stop()
            self._engine_ids = set()
            if self.front is not None:
                await self.front.stop_accepting()
            self._save_state()
            return
        render = self.engine.render(
            nodes, self.state.slots, pool_size=self.settings.inbound_pool_size
        )
        self.engine.write(render)
        await asyncio.to_thread(self.engine.check)
        if not initial and self.front is not None:
            await self.front.drain(self.settings.drain_grace)
        await self.engine.stop()
        await self.engine.start()
        self._engine_ids = {node.id for node in nodes}
        await self._bind_front()
        self._save_state()

    async def _bind_front(self):
        changed = False
        for slot in self.state.slots:
            if not self.credentials.configured(slot.port):
                self.credentials.ensure(slot.port)
                changed = True
        if changed:
            with self.credentials.locked():
                self.credentials.save()
        routes = {
            (slot.bind_ip, slot.port): (slot.socks_port, self._credential(slot))
            for slot in self.state.slots
        }
        await self.front.rebind(routes)
        for (host, port), reason in self.front.failed.items():
            LOG.error("could not bind %s:%s (%s); the rest keeps serving", host, port, reason)

    def _save_state(self):
        with self.store.locked():
            self.store.save(self.state)

    def _save_stats(self):
        with contextlib.suppress(OSError):
            self.stats.save()

    def _tunnel(self, port, peer, host, target_port):
        address = peer[0] if peer else "?"
        LOG.info("tunnel %s -> %s:%s on %s", address, host, target_port, port)

    # -- status -------------------------------------------------------------

    def status(self):
        tunnels = self.front.tunnels if self.front else 0
        rejected = self.front.rejected if self.front else 0
        daemon_pid = os.getpid()
        engine_pid = self.engine.pid if self.engine else None
        front_pid = getattr(self.front, "pid", None) if self.front else None
        daemon_rss = _proc_rss_mb(daemon_pid)
        engine_rss = _proc_rss_mb(engine_pid)
        front_rss = _proc_rss_mb(front_pid)
        rss_parts = [v for v in (daemon_rss, engine_rss, front_rss) if v is not None]
        total_rss = round(sum(rss_parts), 1) if rss_parts else None
        enforced, active_ips = self.settings.allowlist_spec()
        return {
            "version": VERSION,
            "pid": daemon_pid,
            "uptime_s": int(time.time() - self._started) if self._started else 0,
            "root": str(self.root),
            "nodes": len(self.registry.nodes()),
            "slots": len(self.state.slots),
            "username": self.credentials.username,
            "rejected": rejected,
            "memory_mb": total_rss,
            "daemon_rss_mb": daemon_rss,
            "engine": {
                "running": bool(self.engine and self.engine.running),
                "binary": self.binary,
                "api_port": self.settings.api_port,
                "outbounds": len(self._engine_ids),
                "pid": engine_pid,
                "rss_mb": engine_rss,
                "open_fds": _proc_fds(engine_pid),
            },
            "front": {
                "kind": getattr(self.front, "kind", "python") if self.front else "python",
                "pid": front_pid,
                "rss_mb": front_rss,
                "bind_ip": self.settings.bind_ip,
                "ports": self.front.ports if self.front else [],
                "tunnels": tunnels,
                "authenticated": self.front.authenticated() if self.front else False,
                "username": self.credentials.username,
                "rejected": rejected,
                "allowlist_enforced": enforced,
                "allowlist_active": len(active_ips),
                "allowlist_total": len(self.settings.allow_entries),
                "allowlist_blocked": getattr(self.front, "allowlist_blocked", 0)
                if self.front
                else 0,
            },
            "public_host": self.settings.public_host,
            "rounds": self._rounds,
            "recent_swaps": list(self._swaps[-10:]),
        }

    def _row(self, slot, *, _used=None, _backups=None):
        node = self.registry.get(slot.node_id)
        health = self.stats.health(node.fingerprint)
        if _backups is not None:
            cache_key = (node.tier, slot.bind_ip)
            backups = _backups.get(cache_key)
            if backups is None:
                used = _used if _used is not None else {item.node_id for item in self.state.slots}
                backups = [
                    candidate.id
                    for candidate in self.table.rank(
                        tier=node.tier, exclude=used, bind_ip=slot.bind_ip, limit=3
                    )
                ]
                _backups[cache_key] = backups
        else:
            used = _used if _used is not None else {item.node_id for item in self.state.slots}
            backups = [
                candidate.id
                for candidate in self.table.rank(
                    tier=node.tier, exclude=used, bind_ip=slot.bind_ip, limit=3
                )
            ]
        return {
            "port": slot.port,
            "bind_ip": slot.bind_ip,
            "socks_port": slot.socks_port,
            "node": node.id,
            "label": node.label,
            "tier": node.tier,
            "scheme": node.scheme,
            "server": node.server,
            "exit_ip": health.exit_ip,
            "latency_ms": health.latency_ms,
            "chain_ok": health.chain_ok,
            "chain_ms": health.chain_ms,
            "failures": health.failures,
            "healthy": bool(health.last_ok and not health.quarantined()),
            "pinned": slot.pinned,
            "bound": bool(self.front and (slot.bind_ip, slot.port) in self.front.bound),
            "backups": list(backups),
            "tunnels": (
                self.front.tunnels_for((slot.bind_ip, slot.port)) if self.front else 0
            ),
            "configured": self.credentials.configured(slot.port),
        }

    def ports(self):
        used = {item.node_id for item in self.state.slots}
        backups = {}
        return [
            self._row(slot, _used=used, _backups=backups) for slot in self.table.slots()
        ]

    def nodes(self, tier=None):
        now = time.time()
        rows = []
        assigned = {slot.node_id for slot in self.state.slots}
        peers = self.table.peer_networks()
        for node in sorted(self.registry.nodes(), key=lambda n: (n.tier, n.label.lower())):
            if tier and node.tier != tier:
                continue
            health = self.stats.health(node.fingerprint)
            rows.append(
                {
                    "id": node.id,
                    "label": node.label,
                    "tier": node.tier,
                    "scheme": node.scheme,
                    "server": node.server,
                    "port": node.port,
                    "enabled": node.enabled,
                    "assigned": node.id in assigned,
                    "in_engine": node.id in self._engine_ids,
                    "latency_ms": health.latency_ms,
                    "exit_ip": health.exit_ip,
                    "last_ok": health.last_ok,
                    "failures": health.failures,
                    "quarantined": health.quarantined(now),
                    "score": round(self.table.score(node, _peers=peers, _now=now), 1),
                    "chain_ok": health.chain_ok,
                }
            )
        return rows

    # -- inventory operations ----------------------------------------------

    async def node_add(self, uri, tier="custom", label=None):
        node, created = self.registry.add_uri(uri, tier=tier, label=label, source="relayctl")
        if not created:
            return {"created": False, "node": node.id, "label": node.label, "tier": node.tier}
        self.registry.save()
        await self._apply_engine(extra={node.id})
        result = await self._probe_ids([node.id])
        ok = bool(result.get(node.id, {}).get("ok"))
        if not ok:
            self.registry.set_enabled(node.id, False)
            self.registry.save()
            await self._apply_engine()
        return {
            "created": True,
            "node": node.id,
            "label": node.label,
            "tier": node.tier,
            "enabled": ok,
            "probe": result.get(node.id, {}),
        }

    async def node_import(self, payload, source="relayctl", dry_run=False):
        report = self.registry.import_payload(payload, source=source, dry_run=dry_run)
        output = report.as_dict()
        if dry_run or not report.added:
            return output
        self.registry.save()
        ids = [node.id for node in report.added]
        await self._apply_engine(extra=set(ids))
        results = await self._probe_ids(ids)
        dead = [node_id for node_id in ids if not results.get(node_id, {}).get("ok")]
        for node_id in dead:
            self.registry.set_enabled(node_id, False)
        self.registry.save()
        if dead:
            await self._apply_engine()
        output["dead"] = dead
        output["probed"] = len(results)
        return output

    async def node_remove(self, node_id):
        async with self._lock:
            used = [slot.port for slot in self.state.slots if slot.node_id == node_id]
            if used:
                raise SlotError(
                    f"node {node_id} still serves port(s) {used}; remove those slots first"
                )
            node = self.registry.remove(node_id)
            self.registry.save()
            if self.stats.prune(item.fingerprint for item in self.registry.nodes()):
                self._save_stats()
            if node_id in self._engine_ids:
                await self._apply_engine_locked()
            return {"removed": node.id, "label": node.label}

    async def node_prune(self, disabled_only=True, older_than=None):
        """Remove unused (and by default disabled-only) nodes from inventory."""
        async with self._lock:
            assigned = {slot.node_id for slot in self.state.slots}
            now = time.time()
            removed = []
            for node in list(self.registry.nodes()):
                if node.id in assigned:
                    continue
                if disabled_only and node.enabled:
                    continue
                if older_than is not None and now - node.added_at < float(older_than):
                    continue
                self.registry.remove(node.id)
                removed.append(node.id)
            if removed:
                self.registry.save()
                if self.stats.prune(item.fingerprint for item in self.registry.nodes()):
                    self._save_stats()
                if any(node_id in self._engine_ids for node_id in removed):
                    await self._apply_engine_locked()
            return {"removed": removed, "count": len(removed)}

    async def node_enable(self, node_id, enabled=True):
        node = self.registry.set_enabled(node_id, enabled)
        self.registry.save()
        await self._apply_engine(extra={node.id} if enabled else ())
        return {"node": node.id, "enabled": node.enabled}

    async def node_probe(self, node_ids=None):
        ids = node_ids or [node.id for node in self.registry.nodes() if node.enabled]
        missing = [node_id for node_id in ids if node_id not in self._engine_ids]
        if missing:
            await self._apply_engine(extra=set(missing))
        return await self._probe_ids(ids)

    # -- slot operations ----------------------------------------------------

    async def slot_add(self, port, node_id, pinned=False, bind_ip=None):
        async with self._lock:
            node = self.registry.get(node_id)
            slot = self.table.add(port, node_id, bind_ip=bind_ip, pinned=pinned)
            if (
                node.id not in self._engine_ids
                or not self.engine.running
                or self.engine.last_render is None
                or slot.socks_port not in self.engine.last_render.selectors
            ):
                try:
                    await self._apply_engine_locked(extra={node.id})
                except BaseException:
                    self.table.remove(slot.port, slot.bind_ip)
                    self._save_state()
                    raise
            else:
                self.credentials.ensure(slot.port)
                with self.credentials.locked():
                    self.credentials.save()
                bound = False
                try:
                    selector = self.engine.last_render.selectors[slot.socks_port]
                    await self.engine.set_selector(selector, node.tag)
                    await self.front.bind(
                        slot.bind_ip, slot.port, slot.socks_port, self._credential(slot)
                    )
                    bound = True
                except BaseException:
                    if bound:
                        await self.front.unbind(slot.bind_ip, slot.port)
                    self.table.remove(slot.port, slot.bind_ip)
                    raise
                self._save_state()
            return self._row(slot)

    async def slot_pin(self, port, pinned=True, bind_ip=None):
        async with self._lock:
            slot = self.table.pin(port, pinned=pinned, bind_ip=bind_ip)
            self._save_state()
            return {"port": slot.port, "node": slot.node_id, "pinned": slot.pinned}

    async def engine_restart(self):
        """Re-apply the config: one engine restart, listeners rebound."""
        await self._apply_engine()
        return {
            "running": bool(self.engine and self.engine.running),
            "outbounds": len(self._engine_ids),
        }

    async def slot_remove(self, port, bind_ip=None):
        async with self._lock:
            slot = self.table.remove(port, bind_ip)
            await self.front.unbind(slot.bind_ip, slot.port)
            with self.credentials.locked():
                self.credentials.retire([slot.port])
                self.credentials.save()
            self._save_state()
            return {"port": slot.port, "node": slot.node_id}

    async def slot_swap(self, port, node_id, force=False, bind_ip=None):
        async with self._lock:
            node = self.registry.get(node_id)
            if (
                node.id not in self._engine_ids
                or not self.engine.running
                or self.engine.last_render is None
                or slot.socks_port not in self.engine.last_render.selectors
            ):
                swap = self.table.swap(port, node_id, force=force, bind_ip=bind_ip)
                try:
                    await self._apply_engine_locked(extra={node.id})
                except BaseException:
                    slot = self.table.find(swap.port, swap.bind_ip)
                    if slot is not None:
                        slot.node_id = swap.old_id
                    self._save_state()
                    raise
                return swap.as_dict()
            slot = self.table.require(port, bind_ip)
            swap = self.table.swap(port, node_id, force=force, bind_ip=bind_ip)
            if swap.old_id != swap.new_id:
                selector = self.engine.last_render.selectors[slot.socks_port]
                try:
                    await self.engine.set_selector(selector, node.tag)
                except BaseException:
                    slot.node_id = swap.old_id
                    raise
            self._save_state()
            result = swap.as_dict()
            result["socks_port"] = slot.socks_port
            return result

    # -- probes -------------------------------------------------------------

    def cred_list(self):
        ports = [slot.port for slot in self.state.slots]
        return self.credentials.describe(ports)

    async def cred_rotate(self, port=None, all_ports=False, grace=None, password=None):
        grace = self.settings.auth_grace if grace is None else int(grace)
        slots = {slot.port: slot for slot in self.state.slots}
        targets = sorted(slots) if (all_ports or port is None) else [int(port)]
        if not targets:
            raise RelayError("no ports assigned yet")
        for target in targets:
            if target not in slots:
                raise SlotError(f"no slot on port {target}")
        with self.credentials.locked():
            for target in targets:
                if password:
                    self.credentials.set_password(target, password, grace=grace)
                else:
                    self.credentials.rotate(target, grace=grace)
            self.credentials.save()
        for target in targets:
            slot = slots[target]
            if self.front is not None and (slot.bind_ip, slot.port) in self.front.bound:
                self.front.set_credential(
                    slot.bind_ip, slot.port, self._credential(slot)
                )
        host = self.settings.public_host
        lines = [
            f"{host}:{target}:{self.credentials.username}:{self.credentials.password(target)}"
            for target in targets
            if host
        ]
        LOG.warning(
            "rotated the credential for port(s) %s (previous valid %ss)",
            targets,
            grace,
        )
        return {
            "rotated": targets,
            "grace_s": grace,
            "username": self.credentials.username,
            "lines": lines,
        }

    async def cred_set(self, port, password, grace=None):
        return await self.cred_rotate(port=port, grace=grace, password=password)

    def _port_for_inbound(self, rule):
        match = re.search(r"inbound=s(\d+)", str(rule or ""))
        if not match:
            return None
        return self._ports_by_socks().get(SOCKS_LOW + int(match.group(1)))

    def _probe_hosts(self):
        hosts = {"api.ipify.org", "ifconfig.me", "icanhazip.com"}
        for url in (
            self.settings.probe_url,
            self.settings.canary_url,
            self.settings.chain_url,
        ):
            host = (urlsplit(str(url or "")).hostname or "").lower()
            if host:
                hosts.add(host)
        return hosts

    async def live(self):
        """Active tunnels as the engine sees them, mapped to public ports."""
        empty = {"connections": [], "download": 0, "upload": 0, "available": False}
        if self.engine is None or not self.engine.running:
            return empty
        try:
            data = await self.engine.connections()
        except (EngineError, ValueError):
            return empty
        nodes = {node.tag: node.id for node in self.registry.nodes()}
        probe_hosts = self._probe_hosts()
        rows = []
        for item in data.get("connections") or []:
            meta = item.get("metadata") or {}
            chains = item.get("chains") or []
            host = meta.get("host") or meta.get("destinationIP") or ""
            port = self._port_for_inbound(item.get("rule"))
            rows.append(
                {
                    "port": port,
                    "node": nodes.get(chains[0], chains[0]) if chains else "",
                    "host": host,
                    "destination": f"{meta.get('destinationIP')}:{meta.get('destinationPort')}",
                    "source": meta.get("sourceIP") or "",
                    "upload": int(item.get("upload") or 0),
                    "download": int(item.get("download") or 0),
                    "is_probe": bool(host and host.lower() in probe_hosts),
                }
            )
        rows.sort(key=lambda row: (row["port"] is None, row["port"] or 0))
        return {
            "connections": rows,
            "download": int(data.get("downloadTotal") or 0),
            "upload": int(data.get("uploadTotal") or 0),
            "available": True,
        }

    async def usage(self, window="15m", port=None, ports=None):
        """Time-series traffic & error telemetry across all ports or a selected subset."""
        if self.front is not None:
            if isinstance(self.front, RustFront) and self.front.running:
                await self.front.refresh_stats()
            if time.time() - self.usage_tracker._last_sample_at >= 2.0:
                self.usage_tracker.sample(self.front.port_metrics())
        slot_meta = {}
        for slot in self.state.slots:
            node = self.registry.get(slot.node_id) if self.registry.assigned(slot.node_id) else None
            slot_meta[int(slot.port)] = {
                "node": slot.node_id,
                "tier": node.tier if node is not None else "",
            }
        return self.usage_tracker.snapshot(
            window=window, port=port, ports=ports, slot_meta=slot_meta
        )

    async def _probe_ids(self, ids):
        if not ids:
            return {}
        async with self._probe_lock:
            assigned_socks = {slot.socks_port for slot in self.state.slots}
            # Take temporary probe ports from the TOP of the rendered SOCKS pool
            # while slot allocation takes from the bottom, preventing selector races.
            rendered = (
                sorted(self.engine.last_render.selectors, reverse=True)
                if self.engine and self.engine.last_render
                else []
            )
            free = [port for port in rendered if port not in assigned_socks]
            tags = self.engine.last_render.node_tags if self.engine and self.engine.last_render else {}
            results = {}
            batch = max(1, min(len(free), 12))
            if free:
                for start in range(0, len(ids), batch):
                    chunk = [node_id for node_id in ids[start : start + batch] if node_id in tags]
                    pairs = list(zip(chunk, free[: len(chunk)]))
                    await asyncio.gather(
                        *(self._probe_one(node_id, port, results) for node_id, port in pairs)
                    )
            for node_id in ids:
                if node_id not in results:
                    results[node_id] = {"ok": False, "error": "node is not in the engine"}
            self._save_stats()
            return results

    async def _probe_one(self, node_id, socks_port, results):
        selector = self.engine.last_render.selectors[socks_port]
        tag = self.engine.last_render.node_tags[node_id]
        node = self.registry.get(node_id)
        previous = None
        try:
            with contextlib.suppress(EngineError):
                previous = (await self.engine.selector(selector)).get("now")
            await self.engine.set_selector(selector, tag)
            latency = await liveness(
                socks_port, self.settings.probe_url, timeout=self.settings.timeout
            )
            address = ""
            with contextlib.suppress(RelayError, OSError, asyncio.TimeoutError):
                address = await exit_ip(socks_port, timeout=self.settings.timeout)
            self.stats.success(node.fingerprint, latency_ms=latency, exit_ip=address)
            results[node_id] = {"ok": True, "latency_ms": latency, "exit_ip": address}
        except (RelayError, OSError, asyncio.TimeoutError) as exc:
            self.stats.failure(
                node.fingerprint,
                error=str(exc),
                threshold=self.settings.failures,
                cooldown=self.settings.cooldown,
            )
            results[node_id] = {"ok": False, "error": str(exc)[:160]}
        finally:
            if previous:
                with contextlib.suppress(EngineError):
                    await self.engine.set_selector(selector, previous)

    async def probe_all(self, include_chain=False):
        rows = self.table.slots()
        semaphore = asyncio.Semaphore(6)

        async def one(slot):
            async with semaphore:
                node = self.registry.get(slot.node_id)
                try:
                    latency = await liveness(
                        slot.socks_port, self.settings.probe_url, timeout=self.settings.timeout
                    )
                    self.stats.success(node.fingerprint, latency_ms=latency)
                    result = {"ok": True, "latency_ms": latency}
                    with contextlib.suppress(RelayError, OSError, asyncio.TimeoutError):
                        address = await exit_ip(slot.socks_port, timeout=self.settings.timeout)
                        self.stats.set(node.fingerprint, exit_ip=address)
                        result["exit_ip"] = address
                except (RelayError, OSError, asyncio.TimeoutError) as exc:
                    self.stats.failure(
                        node.fingerprint,
                        error=str(exc),
                        threshold=self.settings.failures,
                        cooldown=self.settings.cooldown,
                    )
                    result = {"ok": False, "error": str(exc)[:160]}
                if include_chain:
                    probe = await self._chain_one(slot)
                    result["chain"] = {
                        "status": probe.status,
                        "ok": probe.ok,
                        "ms": probe.ms,
                        "markers": probe.markers_ok,
                        "blocked": probe.blocked,
                        "error": probe.error,
                    }
                return slot.port, result

        pairs = await asyncio.gather(*(one(slot) for slot in rows))
        self._save_stats()
        return {str(port): result for port, result in pairs}

    async def _chain_one(self, slot):
        result = await chain_probe(
            slot.port,
            self.settings,
            user=self.credentials.username,
            password=self.credentials.password(slot.port),
            proxy_host=self._probe_host_for(slot.bind_ip),
        )
        node = self.registry.get(slot.node_id)
        self.stats.set(
            node.fingerprint,
            chain_ok=bool(result.ok),
            chain_ms=float(result.ms) if result.ms else None,
        )
        return result

    async def chain_test(self, ports=None):
        wanted = set(ports or [])
        rows = [slot for slot in self.table.slots() if not wanted or slot.port in wanted]
        semaphore = asyncio.Semaphore(4)

        async def one(slot):
            async with semaphore:
                probe = await self._chain_one(slot)
                return slot.port, {
                    "status": probe.status,
                    "ok": probe.ok,
                    "ms": probe.ms,
                    "size": probe.size,
                    "markers": probe.markers_ok,
                    "blocked": probe.blocked,
                    "error": probe.error,
                }

        pairs = await asyncio.gather(*(one(slot) for slot in rows))
        self._save_stats()
        return {str(port): result for port, result in pairs}

    # -- settings -----------------------------------------------------------

    def _sync_allowlist(self):
        if self.front is None:
            return
        enforced, active = self.settings.allowlist_spec()
        try:
            self.front.set_allowlist(enforced, active)
        except FrontError as exc:
            LOG.warning("could not push allowlist to front: %s", exc)

    def _firewall_span(self):
        ports = sorted(slot.port for slot in self.state.slots)
        if not ports:
            return PUBLIC_LOW, PUBLIC_HIGH
        return min(min(ports), PUBLIC_LOW), max(max(ports), PUBLIC_HIGH)

    def allowlist_get(self):
        enforced, active = self.settings.allowlist_spec()
        span_low, span_high = self._firewall_span()
        return {
            "enforced": enforced,
            "allow_from": list(active),
            "entries": [entry.to_dict() for entry in self.settings.allow_entries],
            "range": [span_low, span_high],
        }

    def allowlist_set(self, entries=()):
        if not isinstance(entries, list):
            raise RelayError("entries must be a list")
        parsed = []
        seen = set()
        for raw in entries:
            try:
                entry = AllowEntry.from_dict(raw)
            except ValueError as exc:
                raise RelayError(str(exc)) from None
            if entry.ip in seen:
                continue
            seen.add(entry.ip)
            parsed.append(entry)
        self.settings.allow_entries = tuple(parsed)
        self.settings.allow_from = tuple(entry.ip for entry in parsed if entry.enabled)
        self.settings.normalised()
        self.state.settings = self.settings
        if self.table is not None:
            self.table.settings = self.settings
        self._save_state()
        self._sync_allowlist()
        return self.allowlist_get()

    def settings_get(self):
        return self.settings.to_dict()

    def settings_set(self, **changes):
        payload = {**self.settings.to_dict(), **changes}
        # Legacy flat `allow_from` updates reconcile structured `allow_entries`
        # while preserving existing labels for matching IPs.
        if "allow_from" in changes and "allow_entries" not in changes:
            labels = {entry.ip: entry.label for entry in self.settings.allow_entries}
            raw_from = changes["allow_from"]
            items = (
                [p.strip() for p in raw_from.split(",") if p.strip()]
                if isinstance(raw_from, str)
                else [str(p).strip() for p in (raw_from or ()) if str(p).strip()]
            )
            rebuilt = []
            seen = set()
            for item in items:
                try:
                    entry = AllowEntry.from_dict({"ip": item, "enabled": True, "label": labels.get(item, "")})
                except ValueError as exc:
                    raise RelayError(str(exc)) from None
                if entry.ip not in seen:
                    seen.add(entry.ip)
                    rebuilt.append(entry.to_dict())
            payload["allow_entries"] = rebuilt
        updated = Settings.from_dict(payload)
        restart = updated.api_port != self.settings.api_port or updated.bind_ip != self.settings.bind_ip
        self.state.settings = updated
        self.settings = updated
        self.table.settings = updated
        self._save_state()
        self._sync_allowlist()
        output = updated.to_dict()
        output["restart_required"] = restart
        return output

    # -- export and firewall ------------------------------------------------

    def export(self, host=None, port=None):
        host = host or self.settings.public_host
        if not host:
            raise RelayError(
                "no public host configured; set it with "
                "`relayctl settings set public_host <ip>` or pass --host"
            )
        ports = [slot.port for slot in self.table.slots()]
        if port is not None:
            if int(port) not in ports:
                raise SlotError(f"no slot on port {port}")
            ports = [int(port)]
        try:
            lines = self.credentials.lines(host, ports)
        except StateError as exc:
            raise RelayError(str(exc)) from None
        return "\n".join(lines) + ("\n" if lines else "")

    def firewall(self):
        ports = sorted(slot.port for slot in self.state.slots)
        enforced, sources = self.settings.allowlist_spec()
        sources_list = list(sources)
        entries = [entry.to_dict() for entry in self.settings.allow_entries]
        span_low, span_high = self._firewall_span()
        if not ports:
            return {
                "ports": [],
                "range": [span_low, span_high],
                "enforced": enforced,
                "allow_from": sources_list,
                "entries": entries,
                "rules": [],
                "per_port": [],
            }
        rules = [
            f"ufw allow from {address} to any port {span_low}:{span_high} proto tcp comment 'relayd-allow'"
            for address in sources_list
        ]
        rules.append(
            f"# cloud firewall: allow TCP {span_low}-{span_high} from "
            + (", ".join(sources_list) or "<app egress>")
        )
        per_port = [
            f"ufw allow from {address} to any port {port} proto tcp comment 'relayd-allow'"
            for address in sources_list
            for port in ports
        ]
        return {
            "ports": ports,
            "range": [span_low, span_high],
            "enforced": enforced,
            "allow_from": sources_list,
            "entries": entries,
            "rules": rules,
            "per_port": per_port,
        }

    # -- bootstrap ----------------------------------------------------------

    async def bootstrap(
        self,
        payload=None,
        *,
        reality=13,
        ss_base=PUBLIC_LOW,
        reality_base=4013,
        allow_from=None,
        public_host=None,
    ):
        """Import one inventory, measure it, then assign ports.

        ``payload`` is the merged document: ``shadowsocks``, ``vless_reality``,
        ``vless_xhttp`` and ``vmess`` sections in one file. A panel export that
        happens to lack the Shadowsocks section still works.
        """
        if allow_from:
            labels = {entry.ip: entry.label for entry in self.settings.allow_entries}
            rebuilt = []
            for item in allow_from:
                try:
                    rebuilt.append(
                        AllowEntry.from_dict(
                            {"ip": item, "enabled": True, "label": labels.get(str(item).strip(), "")}
                        )
                    )
                except ValueError:
                    continue
            self.settings.allow_entries = tuple(rebuilt)
            self.settings.allow_from = tuple(entry.ip for entry in rebuilt)
            self.state.settings = self.settings
            self._sync_allowlist()
        if public_host:
            self.settings.public_host = public_host
            self.state.settings = self.settings
        if payload is None:
            raise RelayError("bootstrap needs an inventory payload")
        imported = {}
        report = self.registry.import_payload(payload, source="inventory")
        imported["inventory"] = report.as_dict()
        added = [node.id for node in report.added]
        self.registry.save()
        if added:
            await self._apply_engine(extra=set(added))
            results = await self._probe_ids(added)
            dead = [node_id for node_id in added if not results.get(node_id, {}).get("ok")]
            for node_id in dead:
                self.registry.set_enabled(node_id, False)
            self.registry.save()
            if dead:
                await self._apply_engine()

        assignments = []
        ss_nodes = [node for node in self.registry.nodes() if node.tier == "ss" and node.enabled]
        ss_assigned = 0
        for index, node in enumerate(sorted(ss_nodes, key=lambda n: n.label.lower())):
            port = ss_base + index
            if port > PUBLIC_HIGH or self.table.find(port) is not None:
                continue
            try:
                slot = self.table.add(port, node.id)
            except RelayError:
                continue
            ss_assigned += 1
            assignments.append({"port": slot.port, "node": node.id, "tier": node.tier})

        if reality:
            reality_start = max(reality_base, ss_base + ss_assigned)
            used = {slot.node_id for slot in self.state.slots}
            chosen = []
            for tier in ("premium", "recommend", "free"):
                need = reality - len(chosen)
                if need <= 0:
                    break
                chosen.extend(
                    self.table.rank(tier=tier, exclude=used | {n.id for n in chosen}, limit=need)
                )
            for index, node in enumerate(chosen):
                port = reality_start + index
                if port > PUBLIC_HIGH or self.table.find(port) is not None:
                    continue
                try:
                    slot = self.table.add(port, node.id)
                except RelayError:
                    continue
                assignments.append({"port": slot.port, "node": node.id, "tier": node.tier})

        self._save_state()
        await self._apply_engine()
        return {
            "imported": imported,
            "assigned": assignments,
            "ports": len(assignments),
            "ss_available": len(ss_nodes),
            "reality_available": len(
                [node for node in self.registry.nodes() if node.scheme == "vless" and node.enabled]
            ),
        }

    # -- monitor ------------------------------------------------------------

    async def _engine_guard(self):
        """Restart the engine if its process died. True when a restart was done."""
        engine = self.engine
        if engine is None or engine.running or self._restarting:
            return False
        if not self._engine_ids:
            # Nothing rendered yet (empty inventory): there is no engine to keep
            # alive, and pretending to restart it every 10 s is just log noise.
            return False
        self._restarting = True
        try:
            LOG.error(
                "engine process is not running; restarting it from %s",
                engine.config_path,
            )
            await self._apply_engine()
        finally:
            self._restarting = False
        LOG.warning("engine restarted (%d outbounds)", len(self._engine_ids))
        return True

    async def _front_guard(self):
        """Restart the Rust data plane if its subprocess exited unexpectedly."""
        front = self.front
        if not isinstance(front, RustFront) or front.running:
            return False
        LOG.error("relayd-front process is not running; restarting it")
        async with self._lock:
            if front.running:
                return False
            await front.start()
            self._sync_allowlist()
            await self._bind_front()
        LOG.warning("relayd-front restarted (%d bound ports)", len(front.bound))
        return True

    async def _watchdog_loop(self):
        """Supervise the engine and data plane between probe rounds.

        systemd restarts this daemon, but nothing else would restart the engine
        or data-plane subprocess, so a crash would leave every port down until
        someone noticed. Check every 10 s, back off to 60 s while restarts fail.
        """
        delay = WATCHDOG_INTERVAL
        while True:
            await asyncio.sleep(delay)
            try:
                await self._front_guard()
                await self._engine_guard()
                delay = WATCHDOG_INTERVAL
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001  (supervision must never kill the daemon)
                LOG.exception("watchdog recovery failed; retrying in %ss", int(delay))
                delay = min(delay * 2, WATCHDOG_MAX)

    async def _metrics_loop(self):
        """Sample per-port traffic counters every 10s into fixed ring buffers."""
        ticks = 0
        while True:
            await asyncio.sleep(10.0)
            ticks += 1
            try:
                if self.front is not None:
                    if isinstance(self.front, RustFront) and self.front.running:
                        await self.front.refresh_stats()
                    self.usage_tracker.sample(self.front.port_metrics())
                if ticks % 30 == 0:
                    self.usage_tracker.save()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                LOG.exception("usage metrics sampling failed")

    async def _monitor_loop(self):
        await asyncio.sleep(random.uniform(1.0, 3.0))
        while True:
            try:
                await self._round()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001  (a probe must never kill the daemon)
                LOG.exception("probe round failed")
            await asyncio.sleep(self.settings.probe_interval + random.uniform(0.0, 3.0))

    async def _direct_canary(self):
        return await canary_probe(self.settings.canary_url, timeout=min(6.0, self.settings.timeout))

    def _flap_damped(self, port, *, now=None):
        now = time.time() if now is None else now
        cutoff = now - 3600.0
        recent = sum(
            1 for item in self._swaps if item.get("port") == port and item.get("at", 0.0) >= cutoff
        )
        return recent >= self.settings.max_swaps_per_hour

    async def _probe_standbys(self):
        """Refresh a small rolling slice of unassigned standbys so backups stay warm."""
        budget = self.settings.standby_probes_per_round
        if budget <= 0 or not self._engine_ids:
            return
        assigned = {slot.node_id for slot in self.state.slots}
        standbys = [
            node
            for node in self.registry.nodes()
            if node.enabled and node.id in self._engine_ids and node.id not in assigned
        ]
        if not standbys:
            return
        standbys.sort(
            key=lambda n: (
                self.stats.health(n.fingerprint).last_check or 0.0,
                n.id,
            )
        )
        batch = [node.id for node in standbys[:budget]]
        await self._probe_ids(batch)

    async def _round(self):
        self._rounds += 1
        await self._front_guard()
        await self._engine_guard()
        if isinstance(self.front, RustFront):
            await self.front.refresh_stats()
        if self.credentials.expire():
            with self.credentials.locked():
                self.credentials.save()
        slots = self.table.slots()
        if not slots:
            return
        semaphore = asyncio.Semaphore(4)

        async def one(slot):
            async with semaphore:
                node = self.registry.get(slot.node_id)
                try:
                    latency = await liveness(
                        slot.socks_port, self.settings.probe_url, timeout=self.settings.timeout
                    )
                    return slot, node, latency, None
                except (RelayError, OSError, asyncio.TimeoutError) as exc:
                    return slot, node, None, str(exc)

        outcomes = await asyncio.gather(*(one(slot) for slot in slots))
        failed = [item for item in outcomes if item[3] is not None]

        # Global outage circuit breaker: if >= half of active slots fail at once
        # and the droplet's direct internet canary also fails, suppress mass-swaps
        # and avoid poisoning healthy nodes' quarantine counters.
        if len(slots) >= 3 and len(failed) * 2 >= len(slots):
            if not await self._direct_canary():
                LOG.warning(
                    "global outage detected (%d/%d slots failed and direct canary failed); "
                    "suppressing quarantine and auto-swaps",
                    len(failed),
                    len(slots),
                )
                return

        quarantined = []
        for slot, node, latency, error in outcomes:
            if error is None:
                self.stats.success(node.fingerprint, latency_ms=latency)
            else:
                health = self.stats.failure(
                    node.fingerprint,
                    error=error,
                    threshold=self.settings.failures,
                    cooldown=self.settings.cooldown,
                )
                if health.quarantined():
                    quarantined.append(slot)

        for slot in quarantined:
            if slot.pinned or not self.settings.auto_swap:
                continue
            await self._promote(slot)

        await self._probe_standbys()

        if time.time() - self._last_chain >= self.settings.chain_interval:
            self._last_chain = time.time()
            chain_results = await self.chain_test()
            if self.settings.auto_swap:
                for slot in self.table.slots():
                    if slot.pinned:
                        continue
                    item = chain_results.get(str(slot.port))
                    if item and item.get("blocked"):
                        await self._promote(slot, reason="chain_blocked")
        else:
            self._save_stats()

    async def _verify_candidate(self, candidate):
        """Pre-flight check one standby on a spare SOCKS port before promoting it."""
        if (
            self.engine is None
            or not self.engine.running
            or self.engine.last_render is None
            or candidate.id not in self._engine_ids
        ):
            return True
        assigned_socks = {slot.socks_port for slot in self.state.slots}
        spare = [
            port for port in self.engine.last_render.selectors if port not in assigned_socks
        ]
        if not spare:
            return True
        result = await self._probe_ids([candidate.id])
        return bool(result.get(candidate.id, {}).get("ok"))

    async def _promote(self, slot, *, reason="quarantined"):
        if self._flap_damped(slot.port):
            LOG.warning(
                "flap damping active for port %s (>= %d swaps/hour); holding",
                slot.port,
                self.settings.max_swaps_per_hour,
            )
            return None
        current = self.registry.get(slot.node_id)
        used = {item.node_id for item in self.state.slots}
        candidates = self.table.rank(
            tier=current.tier, exclude=used, bind_ip=slot.bind_ip, limit=5
        )
        if not candidates:
            return None
        current_score = self.table.score(current, bind_ip=slot.bind_ip)
        chosen = None
        for candidate in candidates:
            if (
                reason != "chain_blocked"
                and self.table.score(candidate, bind_ip=slot.bind_ip) <= current_score
            ):
                break
            if await self._verify_candidate(candidate):
                chosen = candidate
                break
            LOG.warning(
                "skipping dead standby %s while promoting port %s",
                candidate.id,
                slot.port,
            )
        if chosen is None:
            LOG.warning("no live same-tier standby available for port %s", slot.port)
            return None

        async with self._lock:
            try:
                swap = self.table.swap(slot.port, chosen.id, bind_ip=slot.bind_ip, force=True)
            except RelayError as exc:
                LOG.warning("cannot promote %s: %s", slot.port, exc)
                return None
            if swap is None or swap.old_id == swap.new_id:
                return None
            node = self.registry.get(swap.new_id)
            if (
                node.id not in self._engine_ids
                or self.engine is None
                or not self.engine.running
                or self.engine.last_render is None
            ):
                try:
                    await self._apply_engine_locked(extra={node.id})
                except RelayError as exc:
                    slot.node_id = swap.old_id
                    LOG.warning("engine reload for %s promotion failed: %s", slot.port, exc)
                    return None
            else:
                selector = self.engine.last_render.selectors[slot.socks_port]
                try:
                    await self.engine.set_selector(selector, node.tag)
                except EngineError as exc:
                    slot.node_id = swap.old_id
                    LOG.warning("selector swap for %s failed: %s", slot.port, exc)
                    return None
                self._save_state()
            record = {
                "at": time.time(),
                "port": slot.port,
                "old": swap.old_id,
                "new": swap.new_id,
                "reason": reason,
            }
            self._swaps.append(record)
            self._swaps[:] = self._swaps[-50:]
            LOG.warning("port %s moved %s -> %s (%s)", slot.port, swap.old_id, swap.new_id, reason)
            return swap
