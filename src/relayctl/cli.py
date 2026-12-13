"""Command line front end. Every verb is a thin call into the control socket."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile

from relayd import AUTHOR, VERSION
from relayd.control import DEFAULT_TIMEOUT, LONG_TIMEOUT, ControlClient, default_root, default_socket
from relayd.errors import ControlError, RelayError
from relayd.files import write_atomic
from relayd.state import normalise_allow_ip
from .firewall_sync import sync_ufw

BACKUP_FILES = ("state.json", "nodes.json", "credentials.json")


def client(args):
    return ControlClient(getattr(args, "socket", None) or default_socket())


def load_payload(path):
    text = Path(path).read_text(encoding="utf-8")
    try:
        return json.loads(text), text
    except json.JSONDecodeError:
        return text, text


def table(rows, headers):
    rows = [[("" if value is None else str(value)) for value in row] for row in rows]
    widths = []
    for index, header in enumerate(headers):
        width = len(str(header))
        for row in rows:
            width = max(width, len(row[index]))
        widths.append(min(width, 48))
    lines = ["  ".join(str(h).ljust(w) for h, w in zip(headers, widths)).rstrip()]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip())
    return "\n".join(lines)


def as_bool(value, default=False):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return default


def coerce(text):
    for cast in (int, float):
        try:
            return cast(text)
        except ValueError:
            continue
    lowered = text.strip().lower()
    if lowered in ("true", "false", "yes", "no", "on", "off"):
        return as_bool(lowered)
    return text


# --------------------------------------------------------------------------- #
# Verbs
# --------------------------------------------------------------------------- #


def cmd_status(args):
    data = client(args).call("status")
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    engine = data["engine"]
    front = data["front"]
    print(f"relayd {data['version']} by {AUTHOR}  up {data['uptime_s']}s")
    print(f"  root      {data['root']}")
    print(f"  engine    {'running' if engine['running'] else 'stopped'} "
          f"({engine['outbounds']} outbounds, api :{engine['api_port']})")
    rejected = data.get("rejected") or front.get("rejected") or 0
    username = data.get("username") or front.get("username") or ""
    print(
        f"  front     {len(front['ports'])} listeners on {front['bind_ip']}, "
        f"{front['tunnels']} tunnels, secrets "
        f"{'per port' if front['authenticated'] else 'MISSING'}"
        + (f", {rejected} refused" if rejected else "")
    )
    print(f"  inventory {data['nodes']} nodes, {data['slots']} slots")
    if data.get("memory_mb") is not None:
        eng_rss = engine.get("rss_mb")
        fds = engine.get("open_fds")
        extra = ""
        if eng_rss is not None:
            extra = f" (engine {eng_rss:.1f} MB"
            if fds is not None:
                extra += f", {fds} fds"
            extra += ")"
        print(f"  memory    {data['memory_mb']:.1f} MB total{extra}")
    if username:
        print(f"  user      {username}")
    if data.get("public_host"):
        print(f"  public    {data['public_host']}")
    if data.get("recent_swaps"):
        print("  recent swaps")
        for item in data["recent_swaps"][-5:]:
            print(f"    port {item['port']}: {item['old']} -> {item['new']} ({item['reason']})")
    return 0


def cmd_ports(args):
    rows = client(args).call("ports")
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("no slots assigned yet; run `relayctl slot add <port> <node>`")
        return 0
    print(
        table(
            [
                (
                    row["port"],
                    row["node"],
                    row["tier"],
                    row["label"][:28],
                    row["exit_ip"] or "-",
                    "-" if row["latency_ms"] is None else f"{row['latency_ms']:.0f}",
                    {True: "ok", False: "fail", None: "-"}[row["chain_ok"]],
                    "ok" if row["healthy"] else f"down({row['failures']})",
                    "pinned" if row["pinned"] else "",
                )
                for row in rows
            ],
            ["port", "node", "tier", "label", "exit", "ms", "chain", "health", ""],
        )
    )
    return 0


def cmd_nodes(args):
    rows = client(args).call("nodes", tier=args.tier)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("inventory is empty; import a panel export or add a link")
        return 0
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
                    "in use" if row["assigned"] else ("engine" if row["in_engine"] else "-"),
                    "quarantined" if row["quarantined"] else "",
                )
                for row in rows
            ],
            ["node", "tier", "scheme", "server", "ms", "score", "state", "", ""],
        )
    )
    return 0


def cmd_node_add(args):
    result = client(args).call(
        "node.add", uri=args.uri, tier=args.tier, label=args.label
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("created", True) else 0


def cmd_node_import(args):
    payload, _ = load_payload(args.file)
    result = client(args).call(
        "node.import",
        payload=payload,
        source=str(args.file),
        dry_run=args.dry_run,
        timeout=LONG_TIMEOUT,
    )
    print(json.dumps(result, indent=2))
    return 0


def cmd_node_remove(args):
    print(json.dumps(client(args).call("node.rm", node_id=args.node), indent=2))
    return 0


def cmd_node_enable(args):
    print(
        json.dumps(
            client(args).call("node.enable", node_id=args.node, enabled=args.enabled),
            indent=2,
        )
    )
    return 0


def cmd_node_probe(args):
    result = client(args).call(
        "node.probe", node_ids=args.node or None, timeout=LONG_TIMEOUT
    )
    print(json.dumps(result, indent=2))
    return 0


def cmd_node_prune(args):
    result = client(args).call(
        "node.prune",
        disabled_only=not args.all,
        older_than=args.older_than,
        timeout=LONG_TIMEOUT,
    )
    print(json.dumps(result, indent=2))
    return 0


def cmd_slot_add(args):
    row = client(args).call(
        "slot.add", port=args.port, node_id=args.node, pinned=args.pinned
    )
    print(json.dumps(row, indent=2))
    return 0


def cmd_slot_remove(args):
    print(json.dumps(client(args).call("slot.rm", port=args.port), indent=2))
    return 0


def cmd_slot_swap(args):
    result = client(args).call(
        "slot.swap", port=args.port, node_id=args.node, force=args.force
    )
    print(json.dumps(result, indent=2))
    return 0


def cmd_slot_pin(args):
    result = client(args).call("slot.pin", port=args.port, pinned=not args.unpin)
    print(json.dumps(result, indent=2))
    return 0


def cmd_engine_restart(args):
    result = client(args).call("engine.restart", timeout=LONG_TIMEOUT)
    print(json.dumps(result, indent=2))
    return 0


def cmd_test(args):
    if args.chain:
        result = client(args).call(
            "chain", ports=args.port or None, timeout=LONG_TIMEOUT
        )
        if args.json:
            print(json.dumps(result, indent=2))
            return 0
        for port, item in sorted(result.items(), key=lambda pair: int(pair[0])):
            state = "ok" if item["ok"] else "FAIL"
            detail = item.get("error") or f"HTTP {item['status']} {item['ms']}ms"
            print(f"{port}  {state:5s} {detail}")
        return 0 if all(item.get("ok") for item in result.values()) else 1
    result = client(args).call(
        "probe", include_chain=False, timeout=LONG_TIMEOUT
    )
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    for port, item in sorted(result.items(), key=lambda pair: int(pair[0])):
        if item["ok"]:
            print(f"{port}  ok   {item['latency_ms']:.0f}ms  exit {item.get('exit_ip', '-')}")
        else:
            print(f"{port}  FAIL {item.get('error', '')}")
    return 0 if all(item["ok"] for item in result.values()) else 1


def cmd_settings(args):
    if args.action == "get":
        data = client(args).call("settings.get")
        print(json.dumps(data, indent=2))
        return 0
    if not args.changes:
        print("usage: relayctl settings set key=value [key=value ...]", file=sys.stderr)
        return 2
    changes = {}
    for change in args.changes:
        key, separator, value = change.partition("=")
        if not separator:
            print(f"ignoring {change!r}: expected key=value", file=sys.stderr)
            continue
        changes[key.strip()] = coerce(value)
    data = client(args).call("settings.set", **changes)
    if "allow_from" in changes or "allow_entries" in changes:
        fw = client(args).call("allowlist.get")
        span = fw.get("range") or [4001, 4100]
        sync = sync_ufw(fw.get("allow_from") or (), span[0], span[1])
        data["ufw_sync"] = sync.summary()
    print(json.dumps(data, indent=2))
    return 0


def cmd_allow(args):
    client_ = client(args)
    current = client_.call("allowlist.get")
    entries = list(current.get("entries") or [])
    action = args.action

    if action == "list":
        if args.json:
            print(json.dumps(current, indent=2))
            return 0
        if not entries:
            print("no egress IPs configured (open to any client with valid credentials)")
            return 0
        enforced = "enforced" if current.get("enforced") else "open"
        active = sum(1 for item in entries if item.get("enabled"))
        print(f"egress allowlist: {active}/{len(entries)} active ({enforced})")
        for item in entries:
            mark = "[x]" if item.get("enabled") else "[ ]"
            label = f"  {item['label']}" if item.get("label") else ""
            state = "" if item.get("enabled") else " (paused)"
            print(f"  {mark} {item['ip']}{label}{state}")
        return 0

    try:
        target = normalise_allow_ip(args.ip)
    except ValueError as exc:
        raise RelayError(str(exc)) from None

    if action == "add":
        found = False
        for item in entries:
            if item["ip"] == target:
                item["enabled"] = True
                if args.label is not None:
                    item["label"] = args.label
                found = True
                break
        if not found:
            entries.append(
                {"ip": target, "enabled": True, "label": args.label or ""}
            )
    elif action in ("enable", "disable"):
        want = action == "enable"
        matched = False
        for item in entries:
            if item["ip"] == target:
                item["enabled"] = want
                matched = True
                break
        if not matched:
            raise RelayError(f"{target} is not in the allowlist")
    elif action == "rm":
        before = len(entries)
        entries = [item for item in entries if item["ip"] != target]
        if len(entries) == before:
            raise RelayError(f"{target} is not in the allowlist")

    updated = client_.call("allowlist.set", entries=entries)
    span = updated.get("range") or [4001, 4100]
    sync = sync_ufw(updated.get("allow_from") or (), span[0], span[1])
    if args.json:
        updated["ufw_sync"] = sync.summary()
        print(json.dumps(updated, indent=2))
        return 0
    verb = {
        "add": "allowed",
        "enable": "enabled",
        "disable": "paused",
        "rm": "removed",
    }[action]
    print(f"{verb} {target} (front enforced · {sync.summary()})")
    return 0


def cmd_cred(args):
    client_ = client(args)
    if args.action == "list":
        data = client_.call("cred.list")
        if args.json:
            print(json.dumps(data, indent=2))
            return 0
        print(f"user {data['username']}")
        if data.get("legacy_grace_s"):
            print(f"legacy shared secret still accepted for {data['legacy_grace_s']}s")
        print(
            table(
                [
                    (
                        row["port"],
                        "set" if row["configured"] else "MISSING",
                        "-" if row["age_s"] is None else f"{row['age_s']}s",
                        f"{row['grace_s']}s" if row["grace_s"] else "",
                    )
                    for row in data["ports"]
                ],
                ["port", "secret", "age", "old valid"],
            )
        )
        return 0
    if args.action == "rotate":
        targets = {"all_ports": True} if args.all else {"port": args.port}
        if not args.all and not args.port:
            print("give a port, or --all", file=sys.stderr)
            return 2
        result = client_.call("cred.rotate", grace=args.grace, **targets)
    else:
        result = client_.call("cred.set", port=args.port, password=args.password, grace=args.grace)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(f"rotated {', '.join(str(port) for port in result['rotated'])}")
    print(f"the previous secret stays valid for {result['grace_s']}s")
    for line in result.get("lines") or []:
        print(f"  {line}")
    if not result.get("lines"):
        print("  (set public_host to see the new lines)")
    return 0


def cmd_live(args):
    data = client(args).call("live")
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    if not data.get("available"):
        print("engine is not running")
        return 1
    if not data["connections"]:
        print("no active tunnels")
        return 0
    print(
        table(
            [
                (
                    row["port"] if row["port"] is not None else "?",
                    row["node"],
                    row["host"] or row["destination"],
                    row["upload"],
                    row["download"],
                )
                for row in data["connections"]
            ],
            ["port", "node", "destination", "up", "down"],
        )
    )
    print(
        f"totals: up {data['upload'] / 1048576:.1f} MB, "
        f"down {data['download'] / 1048576:.1f} MB"
    )
    return 0


def _fmt_bytes(value):
    n = float(value or 0)
    for unit in ("B", "K", "M", "G"):
        if n < 1024.0 or unit == "G":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}T"


def cmd_usage(args):
    data = client(args).call("usage", window=args.window, port=args.port)
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    totals = data.get("totals") or {}
    scope = f"port {args.port}" if args.port else f"all ({len(data.get('ports') or [])} ports)"
    print(
        f"usage [{data.get('window', args.window)}] {scope}: "
        f"down {_fmt_bytes(totals.get('down'))} ({_fmt_bytes(totals.get('rate_down'))}/s), "
        f"up {_fmt_bytes(totals.get('up'))} ({_fmt_bytes(totals.get('rate_up'))}/s), "
        f"tunnels {totals.get('tunnels', 0)}, 502s {totals.get('errors_502', 0)}"
    )
    rows = sorted(
        data.get("ports") or [],
        key=lambda r: (-(r.get("down", 0) + r.get("up", 0)), r.get("port", 0)),
    )
    if args.port:
        rows = [r for r in rows if r.get("port") == args.port]
    if not rows:
        print("no port traffic recorded yet")
        return 0
    print(
        table(
            [
                (
                    r["port"],
                    r.get("node") or "-",
                    _fmt_bytes(r.get("down")),
                    _fmt_bytes(r.get("up")),
                    f"{_fmt_bytes(r.get('rate_down', 0) + r.get('rate_up', 0))}/s",
                    r.get("tunnels", 0),
                    r.get("errors_502", 0),
                )
                for r in rows
            ],
            ["port", "node", "down", "up", "rate", "tunnels", "502"],
        )
    )
    return 0


def cmd_export(args):
    text = client(args).call("export", host=args.host, port=args.port)
    if args.file:
        write_atomic(Path(args.file), text)
        print(f"wrote {len(text.splitlines())} proxy lines to {args.file}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_firewall(args):
    data = client(args).call("firewall")
    if getattr(args, "apply", False):
        span = data.get("range") or [4001, 4100]
        sync = sync_ufw(data.get("allow_from") or (), span[0], span[1])
        data["ufw_sync"] = sync.summary()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    if not data["ports"]:
        print("no slots assigned yet")
        return 0
    print(f"ports {data['range'][0]}-{data['range'][1]} from "
          f"{', '.join(data['allow_from']) or '<app egress>'}")
    for rule in data["rules"]:
        print(rule)
    if getattr(args, "apply", False):
        print(f"sync: {data['ufw_sync']}")
    if args.per_port:
        print("\nper-port alternative:")
        for rule in data["per_port"]:
            print(rule)
    return 0


def cmd_bootstrap(args):
    payload, _ = load_payload(args.nodes)
    result = client(args).call(
        "bootstrap",
        payload=payload,
        reality=args.reality,
        allow_from=args.allow_from or None,
        public_host=args.public_host,
        timeout=LONG_TIMEOUT,
    )
    print(json.dumps(result, indent=2))
    return 0


def cmd_backup(args):
    root = Path(args.root) if args.root else default_root()
    present = [name for name in BACKUP_FILES if (root / name).is_file()]
    if not present:
        raise RelayError(f"no state files found in {root}")
    out = Path(args.file)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".relayd-backup.", dir=out.parent)
    os.close(fd)
    try:
        os.chmod(tmp, 0o600)
        with tarfile.open(tmp, "w:gz") as archive:
            for name in present:
                archive.add(root / name, arcname=name)
        os.replace(tmp, out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    print(f"backed up {', '.join(present)} to {out} (mode 0600)")
    return 0


def cmd_restore(args):
    archive_path = Path(args.file)
    if not archive_path.is_file():
        raise RelayError(f"backup archive not found: {archive_path}")
    root = Path(args.root) if args.root else default_root()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    restored = []
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile() or member.name not in BACKUP_FILES:
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            text = handle.read().decode("utf-8")
            # Validate JSON before replacing live files.
            json.loads(text)
            write_atomic(root / member.name, text, mode=0o600)
            restored.append(member.name)
    if not restored:
        raise RelayError(f"{archive_path} contained none of {', '.join(BACKUP_FILES)}")
    print(f"restored {', '.join(restored)} into {root}; run: systemctl restart relayd")
    return 0


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #


def build_parser():
    parser = argparse.ArgumentParser(
        prog="relayctl", description="Control a relayd instance"
    )
    parser.add_argument("--socket", default=None, help="control socket path")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--plain",
        action="store_true",
        help="line menu instead of the full-screen one (bare `relayctl` only)",
    )
    parser.set_defaults(handler=cmd_status)

    sub = parser.add_subparsers(dest="command")

    status = sub.add_parser("status", help="daemon, engine and listener summary")
    status.add_argument("--json", action="store_true")
    status.set_defaults(handler=cmd_status)

    ports = sub.add_parser("ports", help="assigned ports and their upstreams")
    ports.add_argument("--json", action="store_true")
    ports.set_defaults(handler=cmd_ports)

    nodes = sub.add_parser("nodes", help="node inventory")
    nodes.add_argument("--tier", default=None)
    nodes.add_argument("--json", action="store_true")
    nodes.set_defaults(handler=cmd_nodes)

    node = sub.add_parser("node", help="inventory operations")
    node_sub = node.add_subparsers(dest="node_command", required=True)

    add = node_sub.add_parser("add", help="add one share link")
    add.add_argument("uri")
    add.add_argument("--tier", default="custom")
    add.add_argument("--label", default=None)
    add.set_defaults(handler=cmd_node_add)

    imp = node_sub.add_parser("import", help="import a panel export, ss list or link file")
    imp.add_argument("file")
    imp.add_argument("--dry-run", action="store_true")
    imp.set_defaults(handler=cmd_node_import)

    rm = node_sub.add_parser("rm", help="remove a node that serves no port")
    rm.add_argument("node")
    rm.set_defaults(handler=cmd_node_remove)

    enable = node_sub.add_parser("enable", help="re-enable a node")
    enable.add_argument("node")
    enable.set_defaults(handler=cmd_node_enable, enabled=True)

    disable = node_sub.add_parser("disable", help="quarantine a node by hand")
    disable.add_argument("node")
    disable.set_defaults(handler=cmd_node_enable, enabled=False)

    probe = node_sub.add_parser("probe", help="measure nodes through the engine")
    probe.add_argument("node", nargs="*")
    probe.set_defaults(handler=cmd_node_probe)

    prune = node_sub.add_parser("prune", help="remove unused disabled nodes")
    prune.add_argument("--all", action="store_true", help="include unassigned enabled nodes")
    prune.add_argument("--older-than", type=float, default=None, help="minimum age in seconds")
    prune.set_defaults(handler=cmd_node_prune)

    slot = sub.add_parser("slot", help="port assignments")
    slot_sub = slot.add_subparsers(dest="slot_command", required=True)

    slot_add = slot_sub.add_parser("add", help="bind a public port to a node")
    slot_add.add_argument("port", type=int)
    slot_add.add_argument("node")
    slot_add.add_argument("--pinned", action="store_true")
    slot_add.set_defaults(handler=cmd_slot_add)

    slot_rm = slot_sub.add_parser("rm", help="drop a port")
    slot_rm.add_argument("port", type=int)
    slot_rm.set_defaults(handler=cmd_slot_remove)

    slot_swap = slot_sub.add_parser("swap", help="move a port to another node, hot")
    slot_swap.add_argument("port", type=int)
    slot_swap.add_argument("node")
    slot_swap.add_argument("--force", action="store_true")
    slot_swap.set_defaults(handler=cmd_slot_swap)

    slot_pin = slot_sub.add_parser("pin", help="pin or unpin a port against auto-swap")
    slot_pin.add_argument("port", type=int)
    slot_pin.add_argument("--unpin", action="store_true")
    slot_pin.set_defaults(handler=cmd_slot_pin)

    engine = sub.add_parser("engine", help="sing-box engine controls")
    engine_sub = engine.add_subparsers(dest="engine_command", required=True)
    engine_restart = engine_sub.add_parser("restart", help="re-apply config and restart sing-box")
    engine_restart.set_defaults(handler=cmd_engine_restart)

    live = sub.add_parser("live", help="active tunnels, as the engine sees them")
    live.add_argument("--json", action="store_true")
    live.set_defaults(handler=cmd_live)

    usage = sub.add_parser("usage", help="per-proxy traffic history and throughput")
    usage.add_argument(
        "--window",
        choices=("15m", "1h", "24h"),
        default="15m",
        help="rolling time window (default 15m)",
    )
    usage.add_argument("--port", type=int, default=None, help="filter to one public port")
    usage.add_argument("--json", action="store_true")
    usage.set_defaults(handler=cmd_usage)

    cred = sub.add_parser("cred", help="per-port proxy secrets")
    cred_sub = cred.add_subparsers(dest="action", required=True)
    cred_list = cred_sub.add_parser("list", help="port, age, rotation state; never the secret")
    cred_list.add_argument("--json", action="store_true")
    cred_list.set_defaults(handler=cmd_cred, grace=None, port=None, all=False, password=None)
    cred_rotate = cred_sub.add_parser("rotate", help="new secret for one port or all")
    cred_rotate.add_argument("port", nargs="?", type=int, default=None)
    cred_rotate.add_argument("--all", action="store_true")
    cred_rotate.add_argument("--grace", type=int, default=None, help="seconds the old one stays valid")
    cred_rotate.add_argument("--json", action="store_true")
    cred_rotate.set_defaults(handler=cmd_cred, password=None)
    cred_set = cred_sub.add_parser("set", help="set an explicit secret")
    cred_set.add_argument("port", type=int)
    cred_set.add_argument("--password", required=True)
    cred_set.add_argument("--grace", type=int, default=None)
    cred_set.add_argument("--json", action="store_true")
    cred_set.set_defaults(handler=cmd_cred, all=False)

    test = sub.add_parser("test", help="probe every assigned port")
    test.add_argument("port", nargs="*", type=int)
    test.add_argument("--chain", action="store_true", help="full path through the public port")
    test.add_argument("--json", action="store_true")
    test.set_defaults(handler=cmd_test)

    settings = sub.add_parser("settings", help="read or change settings")
    settings_sub = settings.add_subparsers(dest="action", required=True)
    settings_get = settings_sub.add_parser("get")
    settings_get.set_defaults(handler=cmd_settings, changes=[])
    settings_set = settings_sub.add_parser("set")
    settings_set.add_argument("changes", nargs="+")
    settings_set.set_defaults(handler=cmd_settings)

    export = sub.add_parser("export", help="print host:port:user:pass lines")
    export.add_argument("--host", default=None)
    export.add_argument("--port", type=int, default=None, help="only this port")
    export.add_argument("--file", default=None)
    export.set_defaults(handler=cmd_export)

    firewall = sub.add_parser("firewall", help="firewall rules for the assigned range")
    firewall.add_argument("--per-port", action="store_true")
    firewall.add_argument("--apply", action="store_true", help="sync relayd-allow ufw rules now")
    firewall.add_argument("--json", action="store_true")
    firewall.set_defaults(handler=cmd_firewall)

    allow = sub.add_parser("allow", help="manage egress IP allowlist (auto-enforced + ufw sync)")
    allow_sub = allow.add_subparsers(dest="action", required=True)
    allow_list = allow_sub.add_parser("list", help="show saved egress IPs and enabled state")
    allow_list.add_argument("--json", action="store_true")
    allow_list.set_defaults(handler=cmd_allow, ip=None, label=None)
    allow_add = allow_sub.add_parser("add", help="add and allow an IP or CIDR")
    allow_add.add_argument("ip", help="IPv4, IPv6, or CIDR")
    allow_add.add_argument("--label", default=None, help="optional short label")
    allow_add.add_argument("--json", action="store_true")
    allow_add.set_defaults(handler=cmd_allow)
    allow_en = allow_sub.add_parser("enable", help="re-enable a paused IP")
    allow_en.add_argument("ip")
    allow_en.add_argument("--json", action="store_true")
    allow_en.set_defaults(handler=cmd_allow, label=None)
    allow_dis = allow_sub.add_parser("disable", help="pause an IP without deleting it")
    allow_dis.add_argument("ip")
    allow_dis.add_argument("--json", action="store_true")
    allow_dis.set_defaults(handler=cmd_allow, label=None)
    allow_rm = allow_sub.add_parser("rm", help="permanently remove an IP")
    allow_rm.add_argument("ip")
    allow_rm.add_argument("--json", action="store_true")
    allow_rm.set_defaults(handler=cmd_allow, label=None)

    boot = sub.add_parser("bootstrap", help="import an inventory, probe, assign ports")
    boot.add_argument(
        "--nodes",
        default=str(Path.cwd() / "seeds" / "inventory.json"),
        help="merged inventory (default ./seeds/inventory.json)",
    )
    boot.add_argument("--reality", type=int, default=13)
    boot.add_argument("--allow-from", nargs="*", default=None)
    boot.add_argument("--public-host", default=None)
    boot.set_defaults(handler=cmd_bootstrap)

    backup = sub.add_parser("backup", help="archive state, nodes and credentials (0600)")
    backup.add_argument("--root", default=None, help="state directory (default /etc/relayd)")
    backup.add_argument(
        "--file", default="relayd-backup.tar.gz", help="output archive path"
    )
    backup.set_defaults(handler=cmd_backup)

    restore = sub.add_parser("restore", help="restore state, nodes and credentials from archive")
    restore.add_argument("file", help="backup archive path")
    restore.add_argument("--root", default=None, help="state directory (default /etc/relayd)")
    restore.set_defaults(handler=cmd_restore)

    menu = sub.add_parser("menu", help="interactive menu")
    menu.set_defaults(handler=cmd_menu)

    return parser


def cmd_menu(args):
    from . import menu as menu_module

    return menu_module.run(args)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--version", "-V"):
        print(f"relayd {VERSION} by {AUTHOR}")
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        from . import menu as menu_module

        return menu_module.run(args)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return handler(args) or 0
    except ControlError as exc:
        print(f"relayctl: {exc}", file=sys.stderr)
        return 1
    except RelayError as exc:
        print(f"relayctl: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
