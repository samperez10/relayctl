"""``relayctl`` with no arguments: a menu over the same operations.

Three behaviours, one set of calls:

* on a terminal, this process is replaced by ``relayd-tui`` (Rust), which owns
  the screen: fixed header, selected row, palette, no reprint per keystroke;
* if that binary is not installed, the line REPL below runs instead, so a fresh
  host still has a menu;
* without a terminal (a pipe, ``ssh host 'relayctl'``, cron) it prints one
  status line and exits, because a menu that waits for input is how scripts hang.

``--plain`` forces the line REPL. Destructive operations live in the verbs:
a menu that removes a port from a stray keypress is worse than one that says
which command to type.
"""

from __future__ import annotations

import os
import shutil
import sys

from relayd.control import ControlClient, default_socket
from relayd.errors import RelayError

from . import render

HEADER = {
    "ports": "a table of every public port: upstream, exit IP, latency, health",
    "nodes": "the inventory: tier, score, whether it is in use",
    "check": "liveness of every port, or the whole public path",
    "lines": "the host:port:user:pass rows to paste into the app",
    "secrets": "one password per port, with its age and rotation grace",
    "live": "tunnels that are open right now",
    "logs": "recent daemon journal and engine.log",
    "settings": "tunables, as key = value",
    "firewall": "the rules the assigned range needs",
}

HELP = """\
  ports      every public port: upstream, exit IP, latency, health
  nodes      the inventory, with score and state
  check      liveness of each port; `check chain` uses the public path
  lines      the host:port:user:pass rows for the app
  secrets    per-port passwords, their age and grace
  live       tunnels open right now
  logs       recent journal and engine output
  settings   tunables
  firewall   rules for the range
  ?          this list
  q          quit

Change something with a verb: relayctl slot add|swap|rm, node import|enable,
cred rotate. Bare `relayctl` on a terminal opens the full-screen menu.\
"""


def _status(client):
    try:
        return client.call("status")
    except RelayError as exc:
        print(f"relayd: {exc}")
        return None


def _print_block(block):
    for line in block.lines():
        print(line)


def command_ports(client, *_):
    _print_block(render.ports_block(client.call("ports"), _width()))


def command_nodes(client, *_):
    _print_block(render.nodes_block(client.call("nodes"), _width()))


def command_lines(client, *_):
    text = client.call("export") or ""
    print(text, end="" if text.endswith("\n") else "\n")


def command_secrets(client, *_):
    _print_block(render.secrets_block(client.call("cred.list"), _width()))


def command_live(client, *_):
    _print_block(render.live_block(client.call("live"), _width()))


def command_settings(client, *_):
    for line in render.settings_lines(client.call("settings.get")):
        print(line)


def command_firewall(client, *_):
    for rule in client.call("firewall").get("rules") or []:
        print(f"  {rule}")


def command_check(client, *args):
    chain = bool(args and args[0].startswith("chain"))
    from relayd.control import LONG_TIMEOUT

    result = client.call("chain" if chain else "probe", timeout=LONG_TIMEOUT)
    for port, item in sorted(result.items(), key=lambda pair: int(pair[0])):
        if item.get("ok"):
            detail = item.get("error") or f"{item.get('latency_ms', 0):.0f}ms"
            print(f"  {port}  ok    {detail}")
        else:
            print(f"  {port}  FAIL  {item.get('error') or item.get('status')}")


def command_logs(client, *_):
    import subprocess
    from pathlib import Path

    try:
        result = subprocess.run(
            ["journalctl", "-u", "relayd", "-n", "40", "--no-pager", "-o", "cat"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        print(result.stdout.rstrip() or "  (no journal entries)")
    except (OSError, subprocess.SubprocessError):
        print("  journalctl is not available here")
    root = "/etc/relayd"
    with __import__("contextlib").suppress(RelayError, KeyError, TypeError):
        status = client.call("status")
        if isinstance(status, dict) and status.get("root"):
            root = str(status["root"])
    engine_log = Path(root) / "engine.log"
    if engine_log.exists():
        print("  -- engine.log --")
        try:
            with open(engine_log, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - 65536))
                chunk = handle.read().decode("utf-8", "replace")
            tail = chunk.splitlines()[-20:]
            print("\n".join(f"  {line}" for line in tail))
        except OSError as exc:
            print(f"  unreadable: {exc}")


COMMANDS = {
    "ports": command_ports,
    "nodes": command_nodes,
    "check": command_check,
    "lines": command_lines,
    "secrets": command_secrets,
    "live": command_live,
    "logs": command_logs,
    "settings": command_settings,
    "firewall": command_firewall,
}


def _width():
    try:
        return max(40, __import__("shutil").get_terminal_size().columns - 1)
    except OSError:
        return render.DEFAULT_WIDTH


def run_plain(client):
    """Line REPL: the header is printed once, not after every command."""
    status = _status(client)
    if status is None:
        return 1
    print(render.status_line(status, width=_width()))
    print(" ? for commands, q to quit")
    while True:
        try:
            raw = input("relayd › ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not raw:
            continue
        if raw in ("q", "quit", "exit"):
            return 0
        if raw in ("?", "help", "h"):
            print(HELP)
            continue
        name, *args = raw.split()
        handler = COMMANDS.get(name)
        if handler is None:
            print(f" unknown command {name!r} — ? for the list")
            continue
        try:
            handler(client, *args)
        except RelayError as exc:
            print(f" {exc}")


def _tty():
    return sys.stdin.isatty() and sys.stdout.isatty()


def _launch_tui(args):
    """Replace this process with relayd-tui when it is installed.

    ``execv`` is deliberate: one terminal, one owner. If the binary is missing or
    refuses to start, the caller falls back to the line menu.
    """
    binary = shutil.which("relayd-tui")
    if not binary:
        return False
    argv = [binary]
    socket = getattr(args, "socket", None)
    if socket:
        argv.extend(["--socket", str(socket)])
    try:
        os.execv(binary, argv)
    except OSError:
        return False
    return True


def run(args=None):
    client = ControlClient(getattr(args, "socket", None) or default_socket())
    plain = bool(getattr(args, "plain", False))
    if plain or not _tty():
        if plain:
            return run_plain(client)
        status = _status(client)
        if status is None:
            return 1
        print(render.status_line(status, width=_width()))
        print(" no terminal here; use `relayctl <verb>` or `relayctl --plain`")
        return 0
    if _launch_tui(args):
        return 0
    print("relayd-tui is not installed; using the line menu (relayctl --plain)")
    return run_plain(client)
