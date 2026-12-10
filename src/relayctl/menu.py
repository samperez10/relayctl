"""Interactive menu. Thin wrapper: every action is a control-socket call."""

from __future__ import annotations

import json
import sys

from relayd.control import LONG_TIMEOUT, ControlClient, default_socket
from relayd.errors import RelayError
from relayd.slots import PUBLIC_HIGH, PUBLIC_LOW

from .cli import table

MENU = """
  1  ports        assigned ports, upstreams, exit IPs, health
  2  nodes        inventory: tier, latency, score, state
  3  add port     bind a public port to a node
  4  swap         move a port to another node, without dropping the listener
  5  health       probe every port, optionally the full public path
  6  settings     view or change tunables
  7  export       host:port:user:pass lines for the app
  8  firewall     one-shot ufw / cloud rules for the whole range
  q  quit
"""


def ask(prompt, default=None):
    suffix = f" [{default}]" if default not in (None, "") else ""
    try:
        answer = input(f"{prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(0)
    return answer or (default if default is not None else "")


def show_ports(client):
    rows = client.call("ports")
    if not rows:
        print("  no slots assigned")
        return
    print(
        table(
            [
                (
                    row["port"],
                    row["node"],
                    row["tier"],
                    row["label"][:26],
                    row["exit_ip"] or "-",
                    "-" if row["latency_ms"] is None else f"{row['latency_ms']:.0f}",
                    "ok" if row["healthy"] else "down",
                    row["chain_ok"] if row["chain_ok"] is not None else "-",
                )
                for row in rows
            ],
            ["port", "node", "tier", "label", "exit", "ms", "health", "chain"],
        )
    )


def show_nodes(client):
    rows = client.call("nodes")
    if not rows:
        print("  inventory is empty")
        return
    print(
        table(
            [
                (
                    row["id"],
                    row["tier"],
                    row["scheme"],
                    row["server"],
                    "-" if row["latency_ms"] is None else f"{row['latency_ms']:.0f}",
                    row["score"],
                    "on" if row["enabled"] else "off",
                    "in use" if row["assigned"] else "",
                )
                for row in rows
            ],
            ["node", "tier", "scheme", "server", "ms", "score", "state", ""],
        )
    )


def next_free_port(client):
    used = {row["port"] for row in client.call("ports")}
    for port in range(PUBLIC_LOW, PUBLIC_HIGH + 1):
        if port not in used:
            return port
    return None


def best_node(client):
    rows = [row for row in client.call("nodes") if row["enabled"] and not row["assigned"]]
    rows.sort(key=lambda row: (-(row["score"] or 0), row["label"].lower()))
    return rows[0]["id"] if rows else ""


def action_ports(client):
    show_ports(client)


def action_nodes(client):
    show_nodes(client)
    answer = ask("probe all nodes now? (y/N)", "n").lower()
    if answer.startswith("y"):
        result = client.call("node.probe", timeout=LONG_TIMEOUT)
        ok = sum(1 for item in result.values() if item.get("ok"))
        print(f"  {ok}/{len(result)} healthy")


def action_add_port(client):
    port = next_free_port(client)
    if port is None:
        print("  every public port is assigned")
        return
    chosen = ask("port", port)
    node = ask("node (blank = best available)", best_node(client))
    if not node:
        print("  no enabled node available; import one first")
        return
    row = client.call("slot.add", port=int(chosen), node_id=node)
    print(f"  {row['bind_ip']}:{row['port']} -> {row['node']} (engine port {row['socks_port']})")


def action_swap(client):
    show_ports(client)
    port = ask("port to move")
    if not port.isdigit():
        print("  not a port")
        return
    node = ask("new node", best_node(client))
    force = ask("cross tiers? (y/N)", "n").lower().startswith("y")
    result = client.call("slot.swap", port=int(port), node_id=node, force=force)
    print(f"  {result['port']}: {result['old']} -> {result['new']}")


def action_health(client):
    chain = ask("check the full public path too? (y/N)", "n").lower().startswith("y")
    if chain:
        result = client.call("chain", timeout=LONG_TIMEOUT)
        for port, item in sorted(result.items(), key=lambda pair: int(pair[0])):
            state = "ok" if item["ok"] else "FAIL"
            detail = item.get("error") or f"HTTP {item['status']} in {item['ms']}ms"
            print(f"  {port}  {state:5s} {detail}")
        return
    result = client.call("probe", timeout=LONG_TIMEOUT)
    for port, item in sorted(result.items(), key=lambda pair: int(pair[0])):
        if item["ok"]:
            print(f"  {port}  ok   {item['latency_ms']:.0f}ms  exit {item.get('exit_ip', '-')}")
        else:
            print(f"  {port}  FAIL {item.get('error', '')}")


def action_settings(client):
    data = client.call("settings.get")
    print(json.dumps(data, indent=2))
    change = ask("change (key=value, blank to keep)", "")
    if not change:
        return
    key, separator, value = change.partition("=")
    if not separator:
        print("  expected key=value")
        return
    coerced = value
    for cast in (int, float):
        try:
            coerced = cast(value)
            break
        except ValueError:
            continue
    data = client.call("settings.set", **{key.strip(): coerced})
    print(json.dumps(data, indent=2))


def action_export(client):
    text = client.call("export")
    print(text, end="")
    path = ask("write to file (blank to skip)", "")
    if path:
        from relayd.files import write_atomic

        write_atomic(path, text)
        print(f"  wrote {len(text.splitlines())} lines to {path}")


def action_firewall(client):
    data = client.call("firewall")
    for rule in data["rules"]:
        print(f"  {rule}")


ACTIONS = {
    "1": action_ports,
    "2": action_nodes,
    "3": action_add_port,
    "4": action_swap,
    "5": action_health,
    "6": action_settings,
    "7": action_export,
    "8": action_firewall,
}


def run(args=None):
    if not sys.stdin.isatty():
        print("the menu needs a terminal; use a verb such as `relayctl ports`")
        return 2
    client = ControlClient(getattr(args, "socket", None) or default_socket())
    while True:
        try:
            status = client.call("status")
        except RelayError as exc:
            print(f"relayd: {exc}")
            return 1
        print(
            f"\nrelayd {status['version']}  {status['slots']} ports  "
            f"{status['nodes']} nodes  engine "
            f"{'up' if status['engine']['running'] else 'down'}"
        )
        print(MENU)
        choice = ask("choice")
        if choice.lower() in ("q", "quit", "exit"):
            return 0
        action = ACTIONS.get(choice)
        if action is None:
            continue
        try:
            action(client)
        except RelayError as exc:
            print(f"  {exc}")
        except KeyboardInterrupt:
            return 0
