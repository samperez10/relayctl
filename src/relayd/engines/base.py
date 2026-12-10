"""The engine seam: what the rest of the daemon is allowed to ask of it.

Two implementations are conceivable (sing-box now, xray if XHTTP ever matters),
so the daemon talks to this protocol rather than to a sing-box config.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, Sequence


@dataclass(slots=True)
class Render:
    """A rendered engine configuration plus the tags needed to drive it."""

    config: dict
    node_tags: dict = field(default_factory=dict)
    selectors: dict = field(default_factory=dict)
    inbounds: dict = field(default_factory=dict)


class Engine(Protocol):
    """Process plus control API for the tunnelling core."""

    def render(self, nodes, slots) -> Render: ...

    def write(self, render) -> None: ...

    def check(self) -> None: ...

    async def start(self, *, timeout: float = 20.0) -> None: ...

    async def stop(self) -> None: ...

    async def set_selector(self, selector: str, member: str) -> None: ...

    async def selector(self, selector: str) -> dict: ...

    @property
    def running(self) -> bool: ...
