"""Lightweight rolling usage metrics for public proxy ports.

Maintains fixed-size time-series buckets at three resolutions (``15m`` at 10s,
``1h`` at 60s, ``24h`` at 15m) with <400 KB RAM overhead for 100 ports, plus
optional dirty-tracked persistence to ``usage.json`` so 24h graphs survive
daemon restarts.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
import time

from .files import read_json, write_atomic

LOG = logging.getLogger("relayd")
USAGE_VERSION = 1

WINDOWS = {
    "15m": (10, 90),     # 10s buckets x 90 = 15 minutes
    "1h": (60, 60),      # 60s buckets x 60 = 1 hour
    "24h": (900, 96),    # 15m buckets x 96 = 24 hours
}

SPARK_POINTS = 16


def _bucket_ts(now, bucket_s):
    return (int(now) // bucket_s) * bucket_s


def _resample(values, count=SPARK_POINTS):
    if not values or count <= 0:
        return [0] * max(0, count)
    n = len(values)
    if n <= count:
        return [int(v) for v in values]
    out = []
    for i in range(count):
        start = (i * n) // count
        end = max(start + 1, ((i + 1) * n) // count)
        chunk = values[start:end]
        out.append(int(round(sum(chunk) / len(chunk))))
    return out


class _Ring:
    """Compact fixed-horizon time-bucket map keyed by aligned epoch seconds."""

    __slots__ = ("bucket_s", "capacity", "buckets")

    def __init__(self, bucket_s, capacity):
        self.bucket_s = int(bucket_s)
        self.capacity = int(capacity)
        # ts -> [down_bytes, up_bytes, peak_tunnels, errors_502]
        self.buckets = {}

    def record(self, now, down_b, up_b, tunnels, err_502):
        ts = _bucket_ts(now, self.bucket_s)
        row = self.buckets.get(ts)
        if row is None:
            self.buckets[ts] = [int(down_b), int(up_b), int(tunnels), int(err_502)]
        else:
            row[0] += int(down_b)
            row[1] += int(up_b)
            if tunnels > row[2]:
                row[2] = int(tunnels)
            row[3] += int(err_502)
        self.prune(now)

    def prune(self, now):
        cutoff = _bucket_ts(now, self.bucket_s) - (self.capacity - 1) * self.bucket_s
        stale = [ts for ts in self.buckets if ts < cutoff]
        for ts in stale:
            self.buckets.pop(ts, None)

    def dense(self, now):
        """Return ``(down_bps, up_bps, tunnels, errors_502, sum_down, sum_up, sum_502)``."""
        end_ts = _bucket_ts(now, self.bucket_s)
        start_ts = end_ts - (self.capacity - 1) * self.bucket_s
        down_bps = []
        up_bps = []
        tunnels = []
        errors = []
        sum_down = 0
        sum_up = 0
        sum_502 = 0
        step = self.bucket_s
        for idx in range(self.capacity):
            ts = start_ts + idx * step
            row = self.buckets.get(ts)
            if row is None:
                down_bps.append(0)
                up_bps.append(0)
                tunnels.append(0)
                errors.append(0)
            else:
                sum_down += row[0]
                sum_up += row[1]
                sum_502 += row[3]
                down_bps.append(int(round(row[0] / step)))
                up_bps.append(int(round(row[1] / step)))
                tunnels.append(row[2])
                errors.append(row[3])
        return down_bps, up_bps, tunnels, errors, sum_down, sum_up, sum_502

    def to_list(self):
        return [[ts, row[0], row[1], row[2], row[3]] for ts, row in sorted(self.buckets.items())]

    def load_list(self, items, now):
        self.buckets.clear()
        for item in items or ():
            if isinstance(item, list) and len(item) >= 5:
                try:
                    ts = int(item[0])
                    self.buckets[ts] = [int(item[1]), int(item[2]), int(item[3]), int(item[4])]
                except (TypeError, ValueError):
                    continue
        self.prune(now)


class UsageTracker:
    """Tracks per-port and aggregate usage across 15m, 1h, and 24h windows."""

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else None
        # port (int) -> {window_name: _Ring}
        self._ports = {}
        # port (int) -> {"bytes_in": int, "bytes_out": int, "errors_502": int}
        self._last_raw = {}
        # port (int) -> {"down": int, "up": int, "errors_502": int}
        self._totals = {}
        # port (int) -> {"rate_down": int, "rate_up": int, "tunnels": int}
        self._live = {}
        self._last_sample_at = 0.0
        self._dirty = False

    def _rings_for(self, port):
        rings = self._ports.get(port)
        if rings is None:
            rings = {name: _Ring(step, cap) for name, (step, cap) in WINDOWS.items()}
            self._ports[port] = rings
        return rings

    def sample(self, metrics, *, now=None):
        """Ingest cumulative per-port counters from ``front.port_metrics()``."""
        now = time.time() if now is None else float(now)
        dt = max(1.0, now - self._last_sample_at) if self._last_sample_at > 0 else 10.0
        self._last_sample_at = now

        for raw_port, info in (metrics or {}).items():
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                continue
            cur_in = max(0, int(info.get("bytes_in", 0)))
            cur_out = max(0, int(info.get("bytes_out", 0)))
            cur_tunnels = max(0, int(info.get("tunnels", 0)))
            cur_502 = max(0, int(info.get("errors_502", 0)))

            prev = self._last_raw.get(port)
            if prev is None:
                # First observation after start: treat existing counters as delta
                # (for a freshly started front this is 0; if traffic already flowed
                # before the first tick, capture it cleanly).
                d_in, d_out, d_502 = cur_in, cur_out, cur_502
            else:
                d_in = cur_in - prev["bytes_in"] if cur_in >= prev["bytes_in"] else cur_in
                d_out = cur_out - prev["bytes_out"] if cur_out >= prev["bytes_out"] else cur_out
                d_502 = cur_502 - prev["errors_502"] if cur_502 >= prev["errors_502"] else cur_502

            self._last_raw[port] = {
                "bytes_in": cur_in,
                "bytes_out": cur_out,
                "errors_502": cur_502,
            }
            self._live[port] = {
                "rate_down": int(round(d_in / dt)),
                "rate_up": int(round(d_out / dt)),
                "tunnels": cur_tunnels,
            }

            totals = self._totals.setdefault(port, {"down": 0, "up": 0, "errors_502": 0})
            if d_in or d_out or d_502:
                totals["down"] += d_in
                totals["up"] += d_out
                totals["errors_502"] += d_502
                self._dirty = True

            rings = self._rings_for(port)
            if d_in or d_out or cur_tunnels or d_502:
                for ring in rings.values():
                    ring.record(now, d_in, d_out, cur_tunnels, d_502)
            else:
                for ring in rings.values():
                    ring.prune(now)

    def snapshot(self, window="15m", port=None, ports=None, *, slot_meta=None, now=None):
        """Return graph series and per-port summaries for ``window``."""
        now = time.time() if now is None else float(now)
        if window not in WINDOWS:
            window = "15m"
        bucket_s, capacity = WINDOWS[window]
        slot_meta = slot_meta or {}

        known_ports = sorted(set(slot_meta) | set(self._ports) | set(self._totals))
        selected_filter = None
        if port is not None:
            selected_filter = {int(port)}
        elif ports:
            selected_filter = {int(p) for p in ports}

        agg_down = [0] * capacity
        agg_up = [0] * capacity
        agg_tunnels = [0] * capacity
        agg_502 = [0] * capacity
        scope_down_total = 0
        scope_up_total = 0
        scope_502_total = 0
        scope_rate_down = 0
        scope_rate_up = 0
        scope_tunnels = 0

        port_rows = []
        for p in known_ports:
            meta = slot_meta.get(p) or {}
            rings = self._ports.get(p)
            if rings is not None:
                d_bps, u_bps, tuns, errs, w_down, w_up, w_502 = rings[window].dense(now)
            else:
                d_bps = [0] * capacity
                u_bps = [0] * capacity
                tuns = [0] * capacity
                errs = [0] * capacity
                w_down = w_up = w_502 = 0

            live = self._live.get(p) or {}
            rate_down = int(live.get("rate_down", 0))
            rate_up = int(live.get("rate_up", 0))
            live_tunnels = int(live.get("tunnels", 0))
            totals = self._totals.get(p) or {}

            in_scope = selected_filter is None or p in selected_filter
            if in_scope:
                for i in range(capacity):
                    agg_down[i] += d_bps[i]
                    agg_up[i] += u_bps[i]
                    agg_tunnels[i] += tuns[i]
                    agg_502[i] += errs[i]
                scope_down_total += w_down
                scope_up_total += w_up
                scope_502_total += w_502
                scope_rate_down += rate_down
                scope_rate_up += rate_up
                scope_tunnels += live_tunnels

            spark_raw = [d_bps[i] + u_bps[i] for i in range(capacity)]
            port_rows.append(
                {
                    "port": p,
                    "node": meta.get("node", ""),
                    "tier": meta.get("tier", ""),
                    "down": w_down,
                    "up": w_up,
                    "total_down": int(totals.get("down", 0)),
                    "total_up": int(totals.get("up", 0)),
                    "rate_down": rate_down,
                    "rate_up": rate_up,
                    "tunnels": live_tunnels,
                    "errors_502": w_502,
                    "spark": _resample(spark_raw, SPARK_POINTS),
                }
            )

        scope_spark = _resample([agg_down[i] + agg_up[i] for i in range(capacity)], SPARK_POINTS)
        return {
            "window": window,
            "bucket_s": bucket_s,
            "capacity": capacity,
            "scope_port": int(port) if port is not None else None,
            "totals": {
                "down": scope_down_total,
                "up": scope_up_total,
                "rate_down": scope_rate_down,
                "rate_up": scope_rate_up,
                "tunnels": scope_tunnels,
                "errors_502": scope_502_total,
                "peak_down_bps": max(agg_down) if agg_down else 0,
                "peak_up_bps": max(agg_up) if agg_up else 0,
                "spark": scope_spark,
            },
            "series": {
                "down_bps": agg_down,
                "up_bps": agg_up,
                "tunnels": agg_tunnels,
                "errors_502": agg_502,
            },
            "ports": port_rows,
        }

    # -- persistence --------------------------------------------------------

    def load(self, *, now=None):
        if self.path is None or not self.path.exists():
            return self
        now = time.time() if now is None else float(now)
        try:
            doc = read_json(self.path, default=None)
        except Exception as exc:  # noqa: BLE001
            LOG.warning("ignoring unreadable usage history %s: %s", self.path, exc)
            return self
        if not isinstance(doc, dict):
            return self
        for port_str, data in (doc.get("ports") or {}).items():
            try:
                port = int(port_str)
            except (TypeError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            totals = data.get("totals") or {}
            self._totals[port] = {
                "down": max(0, int(totals.get("down", 0))),
                "up": max(0, int(totals.get("up", 0))),
                "errors_502": max(0, int(totals.get("errors_502", 0))),
            }
            rings = self._rings_for(port)
            for name in ("1h", "24h"):
                rings[name].load_list(data.get(name), now)
        self._dirty = False
        return self

    def save(self, *, force=False):
        if self.path is None or (not self._dirty and not force):
            return
        payload = {
            "version": USAGE_VERSION,
            "saved_at": int(time.time()),
            "ports": {},
        }
        for port in sorted(set(self._ports) | set(self._totals)):
            rings = self._ports.get(port) or {}
            totals = self._totals.get(port) or {"down": 0, "up": 0, "errors_502": 0}
            payload["ports"][str(port)] = {
                "totals": totals,
                "1h": rings["1h"].to_list() if "1h" in rings else [],
                "24h": rings["24h"].to_list() if "24h" in rings else [],
            }
        try:
            write_atomic(
                self.path,
                json.dumps(payload, separators=(",", ":")) + "\n",
                sync=False,
            )
            self._dirty = False
        except OSError as exc:
            LOG.warning("could not save usage history %s: %s", self.path, exc)
