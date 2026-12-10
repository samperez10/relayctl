#!/usr/bin/env python3
"""Merge every share list into one inventory file.

    python3 scripts/merge_seeds.py --ss ss_embedded.json \
        --panel 1s-vpn_creeb_vless_vmess.json --out seeds/inventory.json

The output is the single file the installer reads: one section per protocol,
``shadowsocks``, ``vless_reality``, ``vless_xhttp``, ``vmess``. Duplicates are
dropped by connection fingerprint, so the same panel can be merged twice, or a
server can appear in two inputs, without doubling the pool.

Nothing here needs the daemon, the engine, or root.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from relayd.errors import NodeError  # noqa: E402
from relayd.files import write_atomic  # noqa: E402
from relayd.nodes import fingerprint, parse_uri, sections  # noqa: E402

CANONICAL = ("shadowsocks", "vless_reality", "vless_xhttp", "vmess", "vless", "hysteria2")


def _ss_entry(entry):
    return all(key in entry for key in ("server", "port")) and (
        "method" in entry and "password" in entry
    )


def _section_for_uri(uri):
    """Classify a share link by what it says about itself."""
    scheme = uri.split("://", 1)[0].lower()
    if scheme == "ss":
        return "shadowsocks"
    if scheme in ("hysteria2", "hy2"):
        return "hysteria2"
    if scheme == "vmess":
        return "vmess"
    if scheme != "vless":
        return None
    query = parse_qs(urlsplit(uri).query, keep_blank_values=True)

    def one(name):
        values = query.get(name)
        return values[0].lower() if values else ""

    if one("security") == "reality":
        return "vless_reality"
    if one("type") in ("xhttp", "splithttp"):
        return "vless_xhttp"
    return "vless"


def _section_for_entry(entry):
    """Classify one dict from a panel export or a hand-written list."""
    declared = str(entry.get("protocol") or entry.get("scheme") or "").lower()
    if declared in ("ss", "shadowsocks") or _ss_entry(entry):
        return "shadowsocks"
    if declared == "vmess" or (entry.get("id") and entry.get("add")):
        return "vmess"
    if declared in ("hysteria2", "hy2"):
        return "hysteria2"
    if entry.get("uri"):
        return _section_for_uri(str(entry["uri"]))
    security = str(entry.get("security") or "").lower()
    transport = str(entry.get("transport") or entry.get("net") or "").lower()
    if security == "reality":
        return "vless_reality"
    if transport in ("xhttp", "splithttp"):
        return "vless_xhttp"
    if declared == "vless":
        return "vless"
    return None


def _identity(entry):
    """Fingerprint when the link parses, otherwise a stable fallback key."""
    uri = entry.get("uri")
    if uri:
        try:
            return ("fp", fingerprint(parse_uri(str(uri))))
        except NodeError:
            # XHTTP and friends are kept as-is; they are inert until an engine
            # that speaks them exists, and dropping them would lose the link.
            return ("uri", str(uri))
    if _ss_entry(entry):
        return (
            "ss",
            str(entry.get("server")),
            str(entry.get("port")),
            str(entry.get("method")),
            str(entry.get("password")),
        )
    return (
        "raw",
        str(entry.get("server") or entry.get("add") or ""),
        str(entry.get("port") or ""),
        str(entry.get("uuid") or entry.get("id") or ""),
        str(entry.get("public_key") or entry.get("sni") or ""),
    )


def collect(path, buckets, report):
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"cannot read {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise SystemExit(f"{path} is not valid JSON: {exc}") from None

    if isinstance(payload, dict):
        found = sections(payload)
        if found:
            for _name, _scheme, entries in found:
                for entry in entries:
                    if isinstance(entry, dict):
                        report["seen"] += 1
                        add(entry, buckets, report, str(path))
            return report
        if "uri" in payload:
            payload = [payload]
        else:
            raise SystemExit(
                f"{path} has no recognised section; expected shadowsocks, "
                "vless_reality, vless_xhttp or vmess"
            )

    if not isinstance(payload, list):
        raise SystemExit(f"{path}: expected a list or an object with sections")

    for entry in payload:
        if isinstance(entry, str) and "://" in entry:
            entry = {"uri": entry}
        if not isinstance(entry, dict):
            report["skipped"] += 1
            continue
        report["seen"] += 1
        add(entry, buckets, report, str(path))
    return report


def add(entry, buckets, report, origin):
    section = _section_for_entry(entry)
    if section is None:
        report["skipped"] += 1
        report.setdefault("reasons", {})[f"{origin}: unrecognised entry"] = (
            report.get("reasons", {}).get(f"{origin}: unrecognised entry", 0) + 1
        )
        return
    key = _identity(entry)
    if key in report["keys"]:
        report["duplicates"] += 1
        return
    report["keys"].add(key)
    buckets.setdefault(section, []).append(entry)


def summarise(buckets):
    order = [name for name in CANONICAL if buckets.get(name)]
    for name in buckets:
        if name not in order:
            order.append(name)
    return {name: len(buckets[name]) for name in order}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--ss", action="append", default=[], help="Shadowsocks list")
    parser.add_argument(
        "--panel", action="append", default=[], help="panel export, merged inventory, or link list"
    )
    parser.add_argument(
        "--out",
        default=str(ROOT / "seeds" / "inventory.json"),
        help="output path (default seeds/inventory.json)",
    )
    parser.add_argument(
        "--check", action="store_true", help="report counts and validity, write nothing"
    )
    args = parser.parse_args(argv)

    inputs = list(args.ss) + list(args.panel)
    if not inputs:
        parser.error("give at least one --ss or --panel file")

    buckets = {}
    report = {"seen": 0, "duplicates": 0, "skipped": 0, "keys": set()}
    for path in inputs:
        collect(path, buckets, report)

    counts = summarise(buckets)
    total = sum(counts.values())
    if total == 0:
        raise SystemExit("nothing usable was found in the inputs")

    document = {
        "version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "counts": counts,
    }
    for name in CANONICAL:
        if buckets.get(name):
            document[name] = buckets[name]

    for name, count in counts.items():
        print(f"  {count:4d}  {name}")
    print(
        f"  {total:4d}  total"
        f"  ({report['seen']} read, {report['duplicates']} duplicates, "
        f"{report['skipped']} skipped)"
    )

    if args.check:
        return 0

    out = Path(args.out)
    write_atomic(out, json.dumps(document, indent=1) + "\n")
    print(f"wrote {out} ({total} nodes, {out.stat().st_size} bytes, mode 0600)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
