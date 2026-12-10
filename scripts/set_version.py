#!/usr/bin/env python3
"""Set one version everywhere it is written.

    python3 scripts/set_version.py 0.3.0

Three places carry the number, and they must agree: the daemon's
``__init__.py``, the TUI's ``Cargo.toml``, and ``deploy/tui.version`` (what the
installer and the release job pin to). A test fails if they drift, because a
mismatch is exactly what makes a stale daemon look current.
"""
from __future__ import annotations

import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


def _rewrite(path, key, version):
    text = path.read_text(encoding="utf-8")
    replacement = f'{key} = "{version}"'
    new, count = re.subn(rf'(?m)^{re.escape(key)} = "[^"]*"', replacement, text, count=1)
    if count != 1:
        raise SystemExit(f"{path}: expected exactly one `{key} = \"...\"` line")
    path.write_text(new, encoding="utf-8")
    return path


def set_version(root, version):
    """Write ``version`` to all four files. Returns the paths it touched."""
    if not SEMVER.match(version):
        raise SystemExit(f"{version!r} is not X.Y.Z")
    root = Path(root)
    touched = [
        _rewrite(root / "src" / "relayd" / "__init__.py", "VERSION", version),
        _rewrite(root / "tui" / "Cargo.toml", "version", version),
        _rewrite(root / "front" / "Cargo.toml", "version", version),
    ]
    pinned = root / "deploy" / "tui.version"
    pinned.parent.mkdir(parents=True, exist_ok=True)
    pinned.write_text(version + "\n", encoding="utf-8")
    touched.append(pinned)
    return touched


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        raise SystemExit("usage: set_version.py X.Y.Z")
    for path in set_version(ROOT, argv[0]):
        print(f"wrote {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
