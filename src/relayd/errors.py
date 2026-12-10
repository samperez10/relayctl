"""Exception hierarchy.

Every failure the control socket can report carries a stable ``code`` so the
CLI can exit non-zero without matching on message text.
"""
from __future__ import annotations


class RelayError(Exception):
    """Base for everything this package raises on purpose."""

    code = "relay_error"


class NodeError(RelayError):
    """A share link cannot be parsed, or lacks a field the engine needs."""

    code = "node_error"


class StateError(RelayError):
    """state.json, nodes.json or stats.json cannot be read or trusted."""

    code = "state_error"


class SlotError(RelayError):
    """A slot operation is not allowed (pinned, wrong tier, unknown node)."""

    code = "slot_error"


class PortConflict(SlotError):
    """The requested port or socks port is already in use."""

    code = "port_conflict"


class UnknownNode(SlotError):
    """No node with that id is in the inventory."""

    code = "unknown_node"


class EngineError(RelayError):
    """Rendering, checking or running the engine failed."""

    code = "engine_error"


class FrontError(RelayError):
    """A public listener could not bind or the tunnel failed."""

    code = "front_error"


class SocksError(RelayError):
    """The engine refused a SOCKS5 request."""

    code = "socks_error"


class ProxyError(RelayError):
    """An upstream HTTP proxy refused CONNECT."""

    code = "proxy_error"


class ProbeError(RelayError):
    """A health probe could not complete."""

    code = "probe_error"


class ControlError(RelayError):
    """The daemon answered with an error, or could not be reached."""

    code = "control_error"
