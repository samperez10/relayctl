"""sing-box engine: config rendering, validation, process and selector control.

Two facts drove this design, both measured against sing-box 1.14.8:

* One SOCKS inbound per slot is cheap (100 listeners bind in ~100 ms), so the
  whole 4101-4200 block is created once at boot and never regenerated when a
  port is added.
* Every inbound routes to its own ``selector`` outbound. Moving a port to a
  different node is then a single ``PUT /proxies/<selector>`` with no restart;
  only a genuinely new upsteam needs a config write, and that costs one restart.

Selectors reset to their configured default when the process restarts, so the
renderer always writes the current assignment as that default.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import shutil
import subprocess
import urllib.error
import urllib.request

from ..errors import EngineError
from ..files import write_atomic
from .base import Render

DEFAULT_SOCKS_LOW = 4101
DEFAULT_SOCKS_HIGH = 4200


def inbound_tag(index):
    return f"s{index}"


def selector_tag(index):
    return f"sel{index}"


def _tls(params, *, reality=False):
    tls = {
        "enabled": True,
        "server_name": params.sni or params.host or params.server,
    }
    if params.fp:
        tls["utls"] = {"enabled": True, "fingerprint": params.fp}
    if reality:
        tls["reality"] = {
            "enabled": True,
            "public_key": params.pbk,
            "short_id": params.sid,
        }
    if params.alpn:
        tls["alpn"] = list(params.alpn)
    if params.insecure:
        tls["insecure"] = True
    return tls


def _transport(params):
    if params.transport == "ws":
        transport = {"type": "ws", "path": params.path or "/"}
        if params.host:
            transport["headers"] = {"Host": params.host}
        return transport
    if params.transport == "grpc":
        return {"type": "grpc", "service_name": params.service_name or "grpc"}
    return None


def outbound_for(node):
    """Translate a node's derived params into one sing-box outbound."""
    params = node.params
    tag = node.tag
    if params.scheme == "vless":
        outbound = {
            "type": "vless",
            "tag": tag,
            "server": params.server,
            "server_port": params.port,
            "uuid": params.uuid,
        }
        if params.flow:
            outbound["flow"] = params.flow
        if params.security == "reality":
            outbound["tls"] = _tls(params, reality=True)
        elif params.security == "tls":
            outbound["tls"] = _tls(params)
        transport = _transport(params)
        if transport:
            outbound["transport"] = transport
        return outbound
    if params.scheme == "vmess":
        outbound = {
            "type": "vmess",
            "tag": tag,
            "server": params.server,
            "server_port": params.port,
            "uuid": params.uuid,
            "security": params.cipher or "auto",
            "alter_id": params.alter_id,
        }
        if params.security == "tls":
            outbound["tls"] = _tls(params)
        transport = _transport(params)
        if transport:
            outbound["transport"] = transport
        return outbound
    if params.scheme == "ss":
        return {
            "type": "shadowsocks",
            "tag": tag,
            "server": params.server,
            "server_port": params.port,
            "method": params.method,
            "password": params.password,
        }
    if params.scheme == "hysteria2":
        return {
            "type": "hysteria2",
            "tag": tag,
            "server": params.server,
            "server_port": params.port,
            "password": params.password,
            "tls": _tls(params),
        }
    raise EngineError(f"no outbound mapping for scheme {params.scheme!r}")


class SingboxEngine:
    """Supervised sing-box process plus its Clash control API."""

    def __init__(
        self,
        binary,
        config_path,
        *,
        api_port=19190,
        socks_low=DEFAULT_SOCKS_LOW,
        socks_high=DEFAULT_SOCKS_HIGH,
        log_path=None,
    ):
        self.binary = str(binary)
        self.config_path = Path(config_path)
        self.api_port = int(api_port)
        self.socks_low = int(socks_low)
        self.socks_high = int(socks_high)
        self.log_path = Path(log_path) if log_path else None
        self._process = None
        self._log = None
        self.last_render = None

    # -- configuration ------------------------------------------------------

    def render(self, nodes, slots):
        if not nodes:
            raise EngineError("the engine needs at least one enabled node")
        members = [node.tag for node in nodes]
        tags = {node.id: node.tag for node in nodes}
        by_socks = {slot.socks_port: slot for slot in slots}
        inbounds, selectors, rules = [], [], []
        selector_by_socks, inbound_by_socks = {}, {}
        for port in range(self.socks_low, self.socks_high + 1):
            index = port - self.socks_low
            in_tag, sel_tag = inbound_tag(index), selector_tag(index)
            slot = by_socks.get(port)
            if slot is None:
                default = members[0]
            else:
                default = tags.get(slot.node_id)
                if default is None:
                    raise EngineError(
                        f"slot {slot.port} points at {slot.node_id}, "
                        "which is not in the rendered node set"
                    )
            inbounds.append(
                {
                    "type": "socks",
                    "tag": in_tag,
                    "listen": "127.0.0.1",
                    "listen_port": port,
                }
            )
            selectors.append(
                {
                    "type": "selector",
                    "tag": sel_tag,
                    "outbounds": list(members),
                    "default": default,
                }
            )
            rules.append({"inbound": [in_tag], "outbound": sel_tag})
            selector_by_socks[port] = sel_tag
            inbound_by_socks[port] = in_tag
        config = {
            "log": {"level": "warn", "timestamp": True},
            "experimental": {
                "clash_api": {"external_controller": f"127.0.0.1:{self.api_port}"}
            },
            "inbounds": inbounds,
            "outbounds": selectors + [outbound_for(node) for node in nodes],
            # Without this sing-box aborts on hosts where it cannot pick a default
            # interface (observed on Android/Termux).
            "route": {"auto_detect_interface": False, "rules": rules},
        }
        render = Render(
            config=config,
            node_tags=tags,
            selectors=selector_by_socks,
            inbounds=inbound_by_socks,
        )
        self.last_render = render
        return render

    def write(self, render):
        config = getattr(render, "config", render)
        write_atomic(self.config_path, json.dumps(config, indent=1) + "\n")
        return self.config_path

    def check(self):
        if not Path(self.binary).exists() and shutil.which(self.binary) is None:
            raise EngineError(
                f"sing-box binary {self.binary!r} was not found; "
                "install it or start the daemon with --binary"
            )
        try:
            result = subprocess.run(
                [self.binary, "check", "-c", str(self.config_path)],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            raise EngineError("sing-box check did not finish within 60s") from None
        except OSError as exc:
            raise EngineError(f"could not run sing-box: {exc}") from None
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise EngineError(f"engine rejected the config: {detail[:400]}")

    # -- process ------------------------------------------------------------

    @property
    def running(self):
        return self._process is not None and self._process.returncode is None

    @property
    def pid(self):
        return self._process.pid if self.running else None

    async def start(self, *, timeout=20.0):
        if self.running:
            return self
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log = open(self.log_path, "ab")
            sink = self._log
        else:
            sink = asyncio.subprocess.DEVNULL
        try:
            self._process = await asyncio.create_subprocess_exec(
                self.binary,
                "run",
                "-c",
                str(self.config_path),
                stdout=sink,
                stderr=sink,
            )
        except OSError as exc:
            raise EngineError(f"could not start sing-box: {exc}") from None
        await self._wait_ready(timeout)
        return self

    async def _wait_ready(self, timeout):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            if not self.running:
                raise EngineError("sing-box exited during startup; see the engine log")
            try:
                status, _ = await asyncio.to_thread(self._request, "/version")
            except EngineError:
                status = 0
            if status == 200:
                return
            await asyncio.sleep(0.05)
        raise EngineError(f"sing-box did not answer on port {self.api_port} within {timeout}s")

    async def stop(self):
        process, self._process = self._process, None
        if process is not None and process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 5)
            except asyncio.TimeoutError:
                process.kill()
                try:
                    await asyncio.wait_for(process.wait(), 5)
                except asyncio.TimeoutError:
                    pass
        if self._log is not None:
            try:
                self._log.close()
            finally:
                self._log = None
        return self

    # -- control API --------------------------------------------------------

    def _request(self, path, method="GET", payload=None):
        url = f"http://127.0.0.1:{self.api_port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except OSError as exc:
            raise EngineError(f"engine API on port {self.api_port} is unreachable: {exc}") from None

    async def set_selector(self, selector, member):
        status, body = await asyncio.to_thread(
            self._request, f"/proxies/{selector}", "PUT", {"name": member}
        )
        if status not in (200, 204):
            detail = body.decode("utf-8", "replace")[:200]
            raise EngineError(f"engine refused selector {selector} -> {member}: {detail}")
        return selector

    async def selector(self, tag):
        status, body = await asyncio.to_thread(self._request, f"/proxies/{tag}")
        if status != 200:
            raise EngineError(f"engine has no outbound named {tag}")
        return json.loads(body.decode("utf-8", "replace"))

    async def connections(self):
        """Active tunnels and byte totals from the control API."""
        status, body = await asyncio.to_thread(self._request, "/connections")
        if status != 200:
            raise EngineError("engine control API did not return connections")
        return json.loads(body.decode("utf-8", "replace"))

    async def members(self):
        status, body = await asyncio.to_thread(self._request, "/proxies")
        if status != 200:
            raise EngineError("engine control API did not return the outbound list")
        return json.loads(body.decode("utf-8", "replace")).get("proxies", {})
