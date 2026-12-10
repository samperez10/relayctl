#!/usr/bin/env python3
"""Acceptance check for a running relayd: ports, full path, hot swap, memory.

Run it on the relay host after cutover, or on a test box with real upstreams:

    python3 scripts/verify.py --socket /run/relayd.sock

Each port has its own secret now, so there is no password to pass: the script
asks the daemon for the exported lines and uses each port's own credential.

It answers three questions the unit tests cannot:

1. Does every assigned port return the target page through the whole chain
   (public port, credential, engine, upstream)?
2. Does swapping a port move traffic to a different exit without dropping a
   single request on that listener?
3. How much memory does the engine actually use at this slot count?
"""
from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from relayd.control import LONG_TIMEOUT, ControlClient, default_socket  # noqa: E402
from relayd.errors import RelayError  # noqa: E402
from relayd.net import fetch_via_proxy  # noqa: E402

LIVENESS = "http://www.gstatic.com/generate_204"


def rss_mb(pid):
    if not pid:
        return None
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return None
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            return round(int(line.split()[1]) / 1024, 1)
    return None


def count_fds(pid):
    if not pid:
        return None
    try:
        return len(list(Path(f"/proc/{pid}/fd").iterdir()))
    except OSError:
        return None


def credentials(client):
    """port -> (user, password), read from the daemon, never from argv."""
    mapping = {}
    for line in client.call("export").splitlines():
        line = line.strip()
        if not line or line.count(":") < 3:
            continue
        _, port, rest = line.split(":", 2)
        user, _, password = rest.partition(":")
        try:
            mapping[int(port)] = (user, password)
        except ValueError:
            continue
    return mapping


async def hammer(port, user, password, seconds, results, stop):
    """One request after another through the public port, no gaps."""
    while time.monotonic() < stop:
        try:
            response = await fetch_via_proxy(
                port, LIVENESS, user=user, password=password, timeout=8, cap=1024
            )
            results.append(response.status == 204)
        except Exception:  # noqa: BLE001  (a failed request is the measurement)
            results.append(False)
        await asyncio.sleep(0.02)


async def main_async(args):
    client = ControlClient(args.socket or default_socket(), timeout=30)
    status = client.call("status")
    ports = client.call("ports")
    if not ports:
        print("no slots assigned")
        return 1

    print(
        f"relayd {status['version']}: {len(ports)} ports, "
        f"{status['nodes']} nodes, engine "
        f"{'running' if status['engine']['running'] else 'stopped'} "
        f"(pid {status['engine']['pid']})"
    )
    rss = rss_mb(status["engine"]["pid"])
    fds = count_fds(status["engine"]["pid"])
    if rss is not None:
        print(f"engine memory: {rss} MB, {fds} open fds")
    daemon_rss = rss_mb(status.get("pid"))
    if daemon_rss is not None:
        print(f"front/daemon memory: {daemon_rss} MB (pid {status['pid']})")

    print("\n== full path through every public port ==")
    chains = client.call("chain", timeout=LONG_TIMEOUT)
    failures = []
    for port, item in sorted(chains.items(), key=lambda pair: int(pair[0])):
        state = "ok" if item.get("ok") else "FAIL"
        detail = item.get("error") or f"HTTP {item.get('status')} in {item.get('ms')}ms"
        print(f"  {port}  {state:5s} {detail}")
        if not item.get("ok"):
            failures.append(port)
    if failures:
        print(f"\n{len(failures)} port(s) failed the full path: {failures}")
        return 1

    print("\n== hot swap with no dropped listener ==")
    target = args.port or ports[0]["port"]
    row = next((item for item in ports if item["port"] == target), None)
    if row is None:
        print(f"port {target} has no slot")
        return 1
    if not row.get("backups"):
        print("no backup candidate of the same tier to swap to")
        return 1
    replacement = row["backups"][0]
    print(f"  port {target}: {row['node']} ({row['exit_ip']}) -> {replacement}")

    secrets_for = credentials(client)
    if target not in secrets_for:
        print(f"no exported credential for port {target}")
        return 1
    target_user, target_password = secrets_for[target]
    results = []
    stop = time.monotonic() + args.seconds
    pumps = [
        asyncio.create_task(
            hammer(target, target_user, target_password, args.seconds, results, stop)
        )
        for _ in range(max(1, args.concurrency))
    ]
    await asyncio.sleep(min(1.5, args.seconds / 3))
    started = time.monotonic()
    try:
        swap = await asyncio.to_thread(
            client.call, "slot.swap", port=target, node_id=replacement, force=True
        )
    except RelayError as exc:
        for pump in pumps:
            pump.cancel()
        print(f"  swap failed: {exc}")
        return 1
    elapsed = (time.monotonic() - started) * 1000
    await asyncio.gather(*pumps)
    dropped = results.count(False)
    print(
        f"  swap applied in {elapsed:.0f} ms; {len(results)} requests, "
        f"{dropped} failed during the swap"
    )
    after = next(item for item in client.call("ports") if item["port"] == target)
    print(f"  exit now {after['exit_ip']} via {after['node']}")
    if after["exit_ip"] and after["exit_ip"] == row["exit_ip"]:
        print("  note: exit IP did not change; the replacement is behind the same address")
    status_after = client.call("status")
    print(
        f"  engine still {'running' if status_after['engine']['running'] else 'STOPPED'}, "
        f"pid {status_after['engine']['pid']}"
    )
    return 0 if dropped == 0 else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default=None)
    parser.add_argument("--port", type=int, default=None, help="port to exercise")
    parser.add_argument("--seconds", type=float, default=8.0)
    parser.add_argument("--concurrency", type=int, default=3)
    args = parser.parse_args(argv)
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
