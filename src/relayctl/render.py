"""Rendering decisions, kept away from curses so they can be tested.

Everything here is a pure function of data and terminal width. The TUI paints
what these return; the plain REPL prints the same lines. No terminal is needed
to test any of it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

DEFAULT_WIDTH = 80
GAP = 2


@dataclass(slots=True)
class Block:
    """A screen region: optional info lines, a table header, and the body."""

    header: list = field(default_factory=list)
    body: list = field(default_factory=list)
    info: list = field(default_factory=list)

    @property
    def selectable_from(self):
        return len(self.info) + len(self.header)

    def lines(self):
        return list(self.info) + list(self.header) + list(self.body)


def fit(text, width):
    """Truncate to ``width`` cells, marking the cut with ``~``."""
    text = "" if text is None else str(text)
    width = max(1, int(width))
    if len(text) <= width:
        return text
    return text[: width - 1] + "~"


def _columns_for(width, sets):
    for threshold, columns in sets:
        total = sum(size for _, size in columns) + GAP * (len(columns) - 1)
        if width >= threshold and total <= width:
            return columns
    return sets[-1][1]


def _table(columns, rows):
    header = [" " + (GAP * " ").join(fit(name, size).ljust(size) for name, size in columns).rstrip()]
    rule = [" " + (GAP * " ").join("-" * size for _, size in columns).rstrip()]
    body = []
    for values in rows:
        cells = [fit(values.get(name, ""), size).ljust(size) for name, size in columns]
        body.append(" " + (GAP * " ").join(cells).rstrip())
    return header + rule, body


def status_line(status, *, width=DEFAULT_WIDTH):
    """One line: version, credits, counts, engine state."""
    from relayd import AUTHOR, VERSION

    # Show the daemon's version, not ours: a stale daemon must not look current.
    version = status.get("version") or VERSION
    engine = "up" if status.get("engine", {}).get("running") else "down"
    required = [
        f"relayd {version} by {AUTHOR}",
        f"{status.get('slots', 0)} ports",
        f"{status.get('nodes', 0)} nodes",
        f"engine {engine}",
    ]
    optional = [f"{status.get('front', {}).get('tunnels', 0)} tunnels"]
    if status.get("rejected"):
        optional.append(f"{status['rejected']} refused")
    if status.get("username"):
        optional.append(f"user {status['username']}")
    text = " · ".join(required + optional)
    # Drop the least useful fields rather than truncating mid-word.
    while len(text) > width and optional:
        optional.pop()
        text = " · ".join(required + optional)
    return fit(text, width)


# --------------------------------------------------------------------------- #
# Ports
# --------------------------------------------------------------------------- #

PORT_SETS = (
    (100, (("port", 5), ("node", 22), ("exit", 16), ("ms", 5), ("tier", 9), ("state", 8), ("path", 5), ("live", 4))),
    (78, (("port", 5), ("node", 22), ("exit", 16), ("ms", 5), ("state", 8))),
    (56, (("port", 5), ("node", 20), ("state", 8))),
    (0, (("port", 5), ("node", 14), ("state", 6))),
)


def port_columns(width):
    return _columns_for(width, PORT_SETS)


def port_values(row):
    state = "up" if row.get("healthy") else f"down{row.get('failures') or ''}"
    if not row.get("bound", True):
        state += "!"
    if row.get("pinned"):
        state += "P"
    chain = row.get("chain_ok")
    return {
        "port": row.get("port"),
        "node": row.get("node"),
        "exit": row.get("exit_ip") or "-",
        "ms": "-" if row.get("latency_ms") is None else f"{row['latency_ms']:.0f}",
        "tier": row.get("tier"),
        "state": state,
        "path": "-" if chain is None else ("pass" if chain else "fail"),
        "live": row.get("tunnels", 0),
    }


def ports_block(rows, width=DEFAULT_WIDTH):
    if not rows:
        return Block(body=[" no ports assigned yet — press a to add one"])
    columns = port_columns(width)
    header, body = _table(columns, [port_values(row) for row in rows])
    return Block(header=header, body=body)


def port_lines(rows, width=DEFAULT_WIDTH):
    return ports_block(rows, width).lines()


# --------------------------------------------------------------------------- #
# Nodes
# --------------------------------------------------------------------------- #

NODE_SETS = (
    (96, (("node", 22), ("tier", 9), ("scheme", 7), ("server", 16), ("ms", 5), ("score", 6), ("state", 10))),
    (74, (("node", 22), ("tier", 9), ("ms", 5), ("score", 6), ("state", 10))),
    (54, (("node", 20), ("state", 8))),
    (0, (("node", 16), ("state", 6))),
)


def node_columns(width):
    return _columns_for(width, NODE_SETS)


def node_values(row):
    if not row.get("enabled"):
        state = "off"
    elif row.get("quarantined"):
        state = "quarantined"
    elif row.get("assigned"):
        state = "in use"
    elif row.get("in_engine"):
        state = "ready"
    else:
        state = "idle"
    return {
        "node": row.get("id"),
        "tier": row.get("tier"),
        "scheme": row.get("scheme"),
        "server": row.get("server"),
        "ms": "-" if row.get("latency_ms") is None else f"{row['latency_ms']:.0f}",
        "score": row.get("score"),
        "state": state,
    }


def nodes_block(rows, width=DEFAULT_WIDTH, offset=0, limit=None):
    if not rows:
        return Block(body=[" inventory is empty — press i to import a file"])
    columns = node_columns(width)
    end = len(rows) if limit is None else min(len(rows), offset + limit)
    header, body = _table(columns, [node_values(row) for row in rows[offset:end]])
    info = [f" nodes {offset + 1}-{end} of {len(rows)}"] if len(rows) > (end - offset) else []
    return Block(header=header, body=body, info=info)


def node_lines(rows, width=DEFAULT_WIDTH, offset=0, limit=None):
    return nodes_block(rows, width, offset, limit).lines()


# --------------------------------------------------------------------------- #
# Live tunnels
# --------------------------------------------------------------------------- #

LIVE_SETS = (
    (90, (("port", 5), ("node", 22), ("destination", 34), ("up", 9), ("down", 9))),
    (64, (("port", 5), ("node", 20), ("destination", 26))),
    (0, (("port", 5), ("destination", 24))),
)


def live_columns(width):
    return _columns_for(width, LIVE_SETS)


def human_bytes(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "0"
    for unit in ("B", "K", "M", "G"):
        if number < 1024 or unit == "G":
            return f"{number:.0f}{unit}" if unit == "B" else f"{number:.1f}{unit}"
        number /= 1024
    return f"{number:.1f}G"


def live_block(data, width=DEFAULT_WIDTH):
    if not data.get("available"):
        return Block(body=[" engine is not running"])
    rows = data.get("connections") or []
    if not rows:
        return Block(body=[" no active tunnels"])
    columns = live_columns(width)
    header, body = _table(
        columns,
        [
            {
                "port": row.get("port") if row.get("port") is not None else "?",
                "node": row.get("node") or "",
                "destination": row.get("host") or row.get("destination") or "",
                "up": human_bytes(row.get("upload")),
                "down": human_bytes(row.get("download")),
            }
            for row in rows
        ],
    )
    info = [
        f" totals: up {human_bytes(data.get('upload'))} down {human_bytes(data.get('download'))}"
    ]
    return Block(header=header, body=body, info=info)


def live_lines(data, width=DEFAULT_WIDTH):
    return live_block(data, width).lines()


# --------------------------------------------------------------------------- #
# Secrets, settings, firewall
# --------------------------------------------------------------------------- #

SECRET_COLUMNS = (("port", 5), ("secret", 8), ("age", 9), ("old valid", 10))


def secrets_block(data, width=DEFAULT_WIDTH):
    rows = data.get("ports") or []
    info = [f" user {data.get('username', '?')}"]
    if data.get("legacy_grace_s"):
        info.append(f" legacy shared secret accepted for {data['legacy_grace_s']}s")
    if not rows:
        return Block(body=[" no ports assigned yet"], info=info)
    header, body = _table(
        SECRET_COLUMNS,
        [
            {
                "port": row.get("port"),
                "secret": "set" if row.get("configured") else "MISSING",
                "age": "-" if row.get("age_s") is None else f"{row['age_s']}s",
                "old valid": f"{row['grace_s']}s" if row.get("grace_s") else "",
            }
            for row in rows
        ],
    )
    return Block(header=header, body=body, info=info)


def secret_lines(data, width=DEFAULT_WIDTH):
    return secrets_block(data, width).lines()


def settings_lines(data):
    return [f" {key:<18} {data[key]}" for key in sorted(data)]
