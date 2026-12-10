"""Small file helpers shared by the stores.

State files hold credentials, so every write is private, atomic and fsynced
before the rename: a crash leaves either the old file or the new one, never a
half-written bundle of UUIDs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile


def write_atomic(path, text, *, mode=0o600, sync=True):
    """Replace ``path`` with ``text``, privately and atomically."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    handle, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            try:
                os.fchmod(stream.fileno(), mode)
            except (AttributeError, OSError):
                pass
            stream.write(text)
            stream.flush()
            if sync:
                os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def read_json(path, default=None):
    path = Path(path)
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def read_text(path, default=""):
    path = Path(path)
    if not path.exists():
        return default
    return path.read_text(encoding="utf-8")
