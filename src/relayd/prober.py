"""Health probes, run in-process through each slot's own path.

The Clash API's ``/proxies/<tag>/delay`` endpoint exists but reports an error on
Reality outbounds in sing-box 1.14.8 even when real traffic through the same
outbound succeeds, so health is measured the way the app would experience it:

* liveness — a SOCKS dial plus a 204 through the slot's engine port;
* chain — the full public path (port, credential, engine, upstream) against the
  target page, checking that the expected markers are present and that no
  challenge page came back instead.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from .errors import ProbeError
from .net import fetch_via_proxy, fetch_via_socks

IP_URL = "https://api.ipify.org?format=json"


@dataclass(slots=True)
class ChainResult:
    status: int
    markers_ok: bool
    blocked: bool
    ms: int
    size: int
    error: str = ""

    @property
    def ok(self):
        return 200 <= self.status < 400 and self.markers_ok and not self.blocked


async def liveness(socks_port, url, *, timeout=8.0):
    """Milliseconds for one round trip through the engine, or a probe error."""
    response = await fetch_via_socks(socks_port, url, timeout=timeout, cap=4096)
    if response.status >= 400:
        raise ProbeError(f"liveness target answered HTTP {response.status}")
    return float(response.elapsed_ms)


async def exit_ip(socks_port, *, timeout=10.0):
    response = await fetch_via_socks(socks_port, IP_URL, timeout=timeout, cap=4096)
    if response.status != 200:
        raise ProbeError(f"exit-ip lookup answered HTTP {response.status}")
    try:
        return str(json.loads(response.text).get("ip") or "")
    except ValueError:
        raise ProbeError("exit-ip lookup did not return JSON") from None


async def chain(proxy_port, settings, *, user="", password="", timeout=None):
    """Full public path check against the configured page."""
    timeout = timeout or max(settings.timeout, 12.0)
    try:
        response = await fetch_via_proxy(
            proxy_port,
            settings.chain_url,
            user=user,
            password=password,
            timeout=timeout,
            cap=262144,
        )
    except Exception as exc:  # noqa: BLE001  (any failure is a health signal)
        return ChainResult(status=0, markers_ok=False, blocked=False, ms=0, size=0, error=str(exc)[:200])
    text = response.text.lower()
    markers_ok = all(str(marker).lower() in text for marker in settings.chain_markers)
    blocked = any(str(blocker).lower() in text for blocker in settings.chain_blockers)
    return ChainResult(
        status=response.status,
        markers_ok=markers_ok,
        blocked=blocked,
        ms=response.elapsed_ms,
        size=len(response.body),
    )
