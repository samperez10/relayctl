"""Full-screen menu for a running relayd.

Line-oriented menus reprint themselves on every keystroke, which buries both the
screen you were reading and the result of the action you just ran. This keeps a
fixed header, a table body with a selected row, a message area and a footer that
shows only the keys that apply to the current screen.

It is deliberately thin: every decision about *what* to show lives in
:mod:`relayctl.render`, and every action is a control-socket call, so the same
operations stay available as plain `relayctl <verb>` commands.
"""

from __future__ import annotations

import curses
import subprocess
from pathlib import Path

from relayd.control import LONG_TIMEOUT, ControlClient
from relayd.errors import RelayError
from relayd.slots import PUBLIC_HIGH, PUBLIC_LOW

from . import render

SCREENS = (
    ("1", "ports", "ports", "24 public ports, upstreams, exits, health"),
    ("2", "nodes", "nodes", "the inventory: probe, enable, import"),
    ("3", "check", "check", "probe liveness or the whole public path"),
    ("4", "lines", "lines", "the host:port:user:pass rows for the app"),
    ("5", "secrets", "secrets", "per-port passwords; rotate one or all"),
    ("6", "live", "live", "active tunnels, as the engine sees them"),
    ("7", "logs", "logs", "daemon journal and engine output"),
    ("8", "settings", "settings", "tunables, one key at a time"),
    ("9", "firewall", "firewall", "the rules the range needs"),
)

FOOTER_BY_SCREEN = {
    "ports": "a add   m move   r remove   enter detail",
    "nodes": "p probe   e on/off   i import",
    "secrets": "r rotate   R rotate all",
    "check": "l liveness   c full path   R again",
    "lines": "w save to file",
    "live": "R refresh",
    "logs": "R refresh",
    "settings": "e edit",
    "firewall": "",
}

JOURNAL_LINES = 40


class App:
    def __init__(self, client, *, socket_path=None):
        self.client = client
        self.socket = socket_path
        self.screen = "ports"
        self.selected = 0
        self.top = 0
        self.message = []
        self.status = {}
        self.block = render.Block(body=["loading..."])
        self.text = None
        self.width = render.DEFAULT_WIDTH
        self.running = True
        self.stdscr = None
        self._rows = []

    # -- data ---------------------------------------------------------------

    def refresh(self):
        try:
            self.status = self.client.call("status")
        except RelayError as exc:
            self.status = {}
            self.block = render.Block(body=[f" {exc}"])
            return
        try:
            self.block = self.load()
        except RelayError as exc:
            self.block = render.Block(body=[f" {exc}"])
        if self.text is not None:
            self.block = render.Block(body=list(self.text))
        self.clamp()

    def load(self):
        screen = self.screen
        if screen == "ports":
            self._rows = self.client.call("ports")
            return render.ports_block(self._rows, self.width)
        if screen == "nodes":
            self._rows = self.client.call("nodes")
            return render.nodes_block(self._rows, self.width)
        if screen == "live":
            return render.live_block(self.client.call("live"), self.width)
        if screen == "secrets":
            self._rows = self.client.call("ports")
            return render.secrets_block(self.client.call("cred.list"), self.width)
        if screen == "check":
            return render.Block(body=self.text or [" l — liveness of every port", " c — the whole public path"])
        if screen == "lines":
            lines = (self.client.call("export") or "").splitlines() or [" no ports assigned"]
            return render.Block(body=[f" {line}" for line in lines])
        if screen == "settings":
            return render.Block(body=render.settings_lines(self.client.call("settings.get")))
        if screen == "firewall":
            data = self.client.call("firewall")
            lines = list(data.get("rules") or [])
            if not data.get("ports"):
                lines = [" no ports assigned yet"]
            return render.Block(body=[f" {line}" for line in lines])
        if screen == "logs":
            if self.text is None:
                self.text = self.read_logs()
            return render.Block(body=self.text)
        return render.Block(body=[" ?"])

    def read_logs(self):
        lines = []
        try:
            result = subprocess.run(
                ["journalctl", "-u", "relayd", "-n", str(JOURNAL_LINES), "--no-pager", "-o", "cat"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            body = [line for line in result.stdout.splitlines() if line.strip()]
            lines.extend(f" {line}" for line in body[-JOURNAL_LINES:])
        except (OSError, subprocess.SubprocessError):
            lines.append(" journalctl is not available here")
        engine_log = Path("/etc/relayd/engine.log")
        if engine_log.exists():
            try:
                tail = engine_log.read_text(errors="replace").splitlines()[-JOURNAL_LINES:]
                lines.append(" -- engine.log --")
                lines.extend(f" {line}" for line in tail)
            except OSError as exc:
                lines.append(f" engine.log unreadable: {exc}")
        return lines or [" nothing logged yet"]

    def clamp(self):
        total = len(self.block.body)
        if total == 0:
            self.selected = self.top = 0
            return
        self.selected = max(0, min(self.selected, total - 1))

    # -- drawing ------------------------------------------------------------

    def init_colours(self):
        try:
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_CYAN)
            curses.init_pair(3, curses.COLOR_YELLOW, -1)
        except curses.error:
            pass

    def paint(self):
        stdscr = self.stdscr
        height, width = stdscr.getmaxyx()
        self.width = max(render.DEFAULT_WIDTH // 2, width - 1)
        stdscr.erase()
        title = next((item for item in SCREENS if item[1] == self.screen), None)
        subtitle = title[3] if title else ""

        def put(row, text, attr=0):
            if 0 <= row < height:
                try:
                    stdscr.addnstr(row, 0, render.fit(text, width - 1), width - 1, attr)
                except curses.error:
                    pass

        header_attr = curses.color_pair(1) if curses.has_colors() else curses.A_BOLD
        put(0, " " + render.status_line(self.status or {}, width=self.width), header_attr | curses.A_BOLD)
        put(1, f" {self.screen} — {subtitle}", curses.A_BOLD)

        reserved = 4  # subtitle, blank, message, footer
        available = max(1, height - reserved)
        body = self.block.body
        if self.block.info or self.block.header:
            extra = len(self.block.info) + len(self.block.header)
            available = max(1, available - extra)

        selectable = self.screen in ("ports", "nodes", "secrets") and body
        if selectable:
            if self.selected < self.top:
                self.top = self.selected
            elif self.selected >= self.top + available:
                self.top = self.selected - available + 1
            if self.top > max(0, len(body) - available):
                self.top = max(0, len(body) - available)
        else:
            self.top = max(0, min(self.top, max(0, len(body) - available)))

        row = 2
        for line in list(self.block.info) + list(self.block.header):
            put(row, line)
            row += 1
        if not body:
            put(row, " nothing to show")
            row += 1
        for index in range(self.top, min(len(body), self.top + available)):
            attr = 0
            if selectable and index == self.selected:
                attr = curses.color_pair(2) if curses.has_colors() else curses.A_REVERSE
            put(row, body[index], attr)
            row += 1

        message_attr = curses.color_pair(3) if curses.has_colors() else curses.A_BOLD
        base = height - 3
        for index, line in enumerate(self.message[-2:]):
            put(base + index, f" {line}", message_attr)
        hints = FOOTER_BY_SCREEN.get(self.screen, "")
        footer = f" {hints}   1-9 screens   b back   ? help   q quit"
        if self.screen == "nodes" and len(body) > available:
            footer += f"   [{self.selected + 1}/{len(body)}]"
        put(height - 1, footer, curses.A_DIM)
        stdscr.refresh()

    # -- prompts ------------------------------------------------------------

    def ask(self, label, default=""):
        height, width = self.stdscr.getmaxyx()
        prompt = f" {label}" + (f" [{default}]" if default else "") + ": "
        canvas = render.fit(prompt, width - 2)
        self.stdscr.addnstr(height - 3, 0, canvas, width - 2, curses.A_BOLD)
        self.stdscr.clrtoeol()
        self.stdscr.refresh()
        curses.echo()
        try:
            raw = self.stdscr.getstr(height - 3, len(canvas), width - len(canvas) - 2)
        except (curses.error, KeyboardInterrupt):
            return default
        finally:
            curses.noecho()
        answer = raw.decode("utf-8", "replace").strip()
        return answer or default

    def note(self, message):
        self.message.append(str(message))
        self.message[:] = self.message[-4:]

    def wrap(self, call, *args, timeout=None, **kwargs):
        try:
            if timeout is not None:
                return call(*args, timeout=timeout, **kwargs)
            return call(*args, **kwargs)
        except RelayError as exc:
            self.note(f"! {exc}")
            return None

    # -- actions ------------------------------------------------------------

    def current_row(self):
        body = self.block.body
        if not body:
            return None
        rows = getattr(self, "_rows", None)
        if rows is not None and self.selected < len(rows):
            return rows[self.selected]
        return None

    def do_add_port(self):
        ports = self.wrap(self.client.call, "ports") or []
        used = {row["port"] for row in ports}
        free = next((port for port in range(PUBLIC_LOW, PUBLIC_HIGH + 1) if port not in used), None)
        if free is None:
            self.note("! every public port is assigned")
            return
        node = self.ask("port", str(free))
        if not node.isdigit():
            self.note("! not a port")
            return
        node_id = self.ask("node id (blank = best available)", self.best_node())
        if not node_id:
            self.note("! no enabled node to assign")
            return
        row = self.wrap(self.client.call, "slot.add", port=int(node), node_id=node_id)
        if row:
            self.note(f"port {row['port']} -> {row['node']} (engine {row['socks_port']})")

    def best_node(self):
        rows = self.wrap(self.client.call, "nodes") or []
        free = [row for row in rows if row.get("enabled") and not row.get("assigned")]
        free.sort(key=lambda row: (-(row.get("score") or 0), row.get("id") or ""))
        return free[0]["id"] if free else ""

    def do_move(self):
        row = self.current_row()
        if not row:
            return
        backups = row.get("backups") or []
        default = backups[0] if backups else self.best_node()
        if not default:
            self.note("! no replacement available")
            return
        self.note(f"port {row['port']} backups: {', '.join(backups) or 'none'}")
        node_id = self.ask(f"move port {row['port']} to", default)
        if not node_id:
            return
        result = self.wrap(self.client.call, "slot.swap", port=row["port"], node_id=node_id)
        if result is None:
            confirm = self.ask("cross tiers? type yes", "")
            if confirm.lower() == "yes":
                result = self.wrap(
                    self.client.call,
                    "slot.swap",
                    port=row["port"],
                    node_id=node_id,
                    force=True,
                )
        if result:
            self.note(f"port {row['port']}: {result['old']} -> {result['new']}")

    def do_remove(self):
        row = self.current_row()
        if not row:
            return
        typed = self.ask(f"type {row['port']} to remove", "")
        if typed != str(row["port"]):
            self.note("! cancelled")
            return
        if self.wrap(self.client.call, "slot.rm", port=row["port"]) is not None:
            self.note(f"removed port {row['port']}")

    def do_detail(self):
        row = self.current_row()
        if not row:
            return
        lines = [f" {key}: {value}" for key, value in row.items() if key != "backups"]
        lines.append(f" backups: {', '.join(row.get('backups') or []) or 'none'}")
        self.text = lines
        self.block = render.Block(body=lines)
        self.screen = "detail"
        self.selected = 0
        self.top = 0

    def do_probe_node(self):
        row = self.current_row()
        if not row:
            return
        result = self.wrap(
            self.client.call, "node.probe", node_ids=[row["id"]], timeout=LONG_TIMEOUT
        )
        if result:
            item = result.get(row["id"], {})
            self.note(f"{row['id']}: ok" if item.get("ok") else f"! {row['id']}: {item.get('error')}")

    def do_toggle_node(self):
        row = self.current_row()
        if not row:
            return
        target = not row.get("enabled")
        if self.wrap(self.client.call, "node.enable", node_id=row["id"], enabled=target) is not None:
            self.note(f"{row['id']} {'enabled' if target else 'disabled'}")

    def do_import(self):
        path = self.ask("inventory file", "seeds/inventory.json")
        if not path:
            return
        try:
            import json

            payload = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.note(f"! {exc}")
            return
        result = self.wrap(
            self.client.call, "node.import", payload=payload, source=path, timeout=LONG_TIMEOUT
        )
        if result:
            self.note(
                f"imported {result.get('added_count', 0)}, duplicates {result.get('duplicates', 0)}"
            )

    def do_check(self, chain):
        if chain:
            result = self.wrap(self.client.call, "chain", timeout=LONG_TIMEOUT) or {}
        else:
            result = self.wrap(self.client.call, "probe", timeout=LONG_TIMEOUT) or {}
        lines = []
        for port, item in sorted(result.items(), key=lambda pair: int(pair[0])):
            if item.get("ok"):
                lines.append(f" {port}  ok    {item.get('latency_ms', 0):.0f}ms")
            else:
                lines.append(f" {port}  FAIL  {item.get('error') or item.get('status')}")
        self.text = lines or [" nothing to check"]
        self.screen = "check"
        self.block = render.Block(body=self.text)
        self.selected = 0
        self.top = 0
        bad = sum(1 for item in result.values() if not item.get("ok"))
        self.note("all ports passed" if not bad else f"{bad} port(s) failed")

    def do_rotate(self, all_ports=False):
        row = self.current_row() if not all_ports else None
        if not all_ports and not row:
            return
        kwargs = {"all_ports": True} if all_ports else {"port": row["port"]}
        result = self.wrap(self.client.call, "cred.rotate", **kwargs)
        if not result:
            return
        self.note(f"rotated {', '.join(str(port) for port in result['rotated'])}")
        for line in (result.get("lines") or [])[:1]:
            self.note(line)

    def do_save_lines(self):
        text = self.wrap(self.client.call, "export") or ""
        path = self.ask("write lines to", "/root/proxies.txt")
        if not path:
            return
        try:
            Path(path).write_text(text)
            Path(path).chmod(0o600)
            self.note(f"wrote {len(text.splitlines())} lines to {path}")
        except OSError as exc:
            self.note(f"! {exc}")

    def do_edit_setting(self):
        key = self.ask("setting key", "")
        if not key:
            return
        value = self.ask(f"{key} =", "")
        if not value:
            return
        coerced = value
        for cast in (int, float):
            try:
                coerced = cast(value)
                break
            except ValueError:
                continue
        if coerced in ("true", "false"):
            coerced = coerced == "true"
        result = self.wrap(self.client.call, "settings.set", **{key: coerced})
        if result:
            self.note(
                f"{key} = {result.get(key)}"
                + (" (restart required)" if result.get("restart_required") else "")
            )

    # -- input --------------------------------------------------------------

    def on_key(self, key):
        self.message = []
        if key in (ord("q"), ord("Q")) and self.screen != "detail":
            self.running = False
            return
        if key in (ord("b"), ord("B"), 27):
            if self.screen == "detail":
                self.screen = "ports"
                self.text = None
                self.selected = 0
            return
        if key == ord("?"):
            self.screen = "help"
            self.block = render.Block(
                body=[" 1-9  jump to a screen", " up/down, j/k  move", " b, esc  back",
                      " r  rotate / remove (see footer)", " q  quit"]
            )
            self.text = None
            return
        character = chr(key) if 0 <= key < 256 else ""
        for number, name, _label, _desc in SCREENS:
            if character == number:
                self.screen = name
                self.text = None
                self.selected = 0
                self.top = 0
                return
        if key in (curses.KEY_DOWN, ord("j")):
            self.selected += 1
            self.clamp()
            return
        if key in (curses.KEY_UP, ord("k")):
            self.selected -= 1
            self.clamp()
            return
        if key in (curses.KEY_NPAGE, ord(" ")):
            self.selected += 10
            self.clamp()
            return
        if key in (curses.KEY_PPAGE,):
            self.selected -= 10
            self.clamp()
            return
        if key in (curses.KEY_ENTER, 10, 13) and self.screen == "ports":
            self.do_detail()
            return
        if character == "R":
            self.text = None
            self.refresh()
            return

        if self.screen == "ports":
            if character == "a":
                self.do_add_port()
            elif character == "m":
                self.do_move()
            elif character == "r":
                self.do_remove()
        elif self.screen == "nodes":
            if character == "p":
                self.do_probe_node()
            elif character == "e":
                self.do_toggle_node()
            elif character == "i":
                self.do_import()
        elif self.screen == "check":
            if character == "l":
                self.do_check(False)
            elif character == "c":
                self.do_check(True)
        elif self.screen == "lines":
            if character == "w":
                self.do_save_lines()
        elif self.screen == "secrets":
            if character == "r":
                self.do_rotate(False)
            elif character == "R":
                self.do_rotate(True)
        elif self.screen == "settings":
            if character == "e":
                self.do_edit_setting()

    # -- loop ---------------------------------------------------------------

    def run(self, stdscr):
        self.stdscr = stdscr
        try:
            curses.curs_set(0)
        except curses.error:
            pass  # some terminals refuse to hide the cursor; not fatal
        stdscr.keypad(True)
        self.init_colours()
        self.refresh()
        stdscr.timeout(1500)
        while self.running:
            if self.screen == "detail" and self.text is not None:
                self.block = render.Block(body=self.text)
            self.paint()
            key = stdscr.getch()
            if key == -1:
                if self.screen == "live":
                    self.refresh()
                continue
            if key == curses.KEY_RESIZE:
                continue
            self.on_key(key)
            if self.running:
                if self.screen in ("detail", "check") and self.text is not None:
                    continue
                self.refresh()


def run(client, *, socket_path=None):
    app = App(client, socket_path=socket_path)
    try:
        curses.wrapper(app.run)
    except KeyboardInterrupt:
        return 130
    except curses.error as exc:
        print(f"the menu could not start: {exc}")
        print("use `relayctl <verb>` instead, for example `relayctl ports`")
        return 1
    return 0
