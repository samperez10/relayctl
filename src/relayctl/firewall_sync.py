"""Scoped UFW synchronization for relayd's egress IP allowlist.

Only rules tagged with ``# relayd-allow`` are ever added or deleted, so SSH and
other operator-managed firewall rules cannot be touched.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import shutil
import subprocess

from relayd.state import normalise_allow_ip

UFW_COMMENT = "relayd-allow"

# Matches lines from `ufw status numbered` such as:
#   [ 3] 4001:4100/tcp              ALLOW IN    35.94.50.168               # relayd-allow
#   [ 4] 4001:4100/tcp (v6)         ALLOW IN    2001:db8::1                # relayd-allow
_RULE_RE = re.compile(
    r"^\[\s*(\d+)\]\s+\S+(?:\s+\(v6\))?\s+ALLOW(?:\s+IN)?\s+(\S+).*#\s*relayd-allow\b"
)


@dataclass(slots=True)
class SyncResult:
    applied: bool
    added: int = 0
    removed: int = 0
    reason: str = ""

    def summary(self):
        if not self.applied:
            return self.reason or "ufw skipped"
        if self.added == 0 and self.removed == 0:
            return "ufw in sync"
        parts = []
        if self.added:
            parts.append(f"+{self.added}")
        if self.removed:
            parts.append(f"-{self.removed}")
        return "ufw " + " ".join(parts)


def parse_ufw_managed(text):
    """Return ``[(rule_number, canonical_ip), ...]`` for relayd-managed rules."""
    found = []
    for line in str(text or "").splitlines():
        match = _RULE_RE.match(line.strip())
        if not match:
            continue
        number = int(match.group(1))
        raw_ip = match.group(2)
        try:
            canonical = normalise_allow_ip(raw_ip)
        except ValueError:
            canonical = raw_ip
        found.append((number, canonical))
    return found


def sync_ufw(
    enabled_ips,
    span_low=4001,
    span_high=4100,
    *,
    runner=None,
    euid=None,
    ufw_bin=None,
):
    """Reconcile ``# relayd-allow`` UFW rules to match ``enabled_ips``."""
    uid = os.geteuid() if (euid is None and hasattr(os, "geteuid")) else (0 if euid is None else euid)
    if uid != 0:
        return SyncResult(applied=False, reason="run as root to sync ufw")
    binary = ufw_bin if ufw_bin is not None else shutil.which("ufw")
    if not binary:
        return SyncResult(applied=False, reason="ufw not installed")
    run = runner or subprocess.run

    try:
        status = run(
            [binary, "status", "numbered"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return SyncResult(applied=False, reason=f"ufw error: {exc}")

    if status.returncode != 0:
        return SyncResult(applied=False, reason="ufw status failed")
    output = status.stdout or ""
    if "Status: active" not in output:
        return SyncResult(applied=False, reason="ufw inactive")

    wanted = []
    wanted_set = set()
    for raw in enabled_ips or ():
        try:
            ip = normalise_allow_ip(raw)
        except ValueError:
            continue
        if ip not in wanted_set:
            wanted_set.add(ip)
            wanted.append(ip)

    existing = parse_ufw_managed(output)
    kept = set()
    to_delete = []
    for number, ip in existing:
        if ip in wanted_set and ip not in kept:
            kept.add(ip)
        else:
            to_delete.append(number)

    to_add = [ip for ip in wanted if ip not in kept]

    removed = 0
    # Delete highest rule numbers first so remaining rule indices do not shift.
    for number in sorted(to_delete, reverse=True):
        res = run(
            [binary, "--force", "delete", str(number)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0:
            removed += 1

    added = 0
    for ip in to_add:
        res = run(
            [
                binary,
                "allow",
                "from",
                ip,
                "to",
                "any",
                "port",
                f"{int(span_low)}:{int(span_high)}",
                "proto",
                "tcp",
                "comment",
                UFW_COMMENT,
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0:
            added += 1

    return SyncResult(applied=True, added=added, removed=removed)
