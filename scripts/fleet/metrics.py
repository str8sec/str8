"""Prometheus text exposition format (0.0.4) metrics collector for fleet-monitor."""

from contextlib import closing
import time

from . import locks as _fleet_locks
from . import soc_ops as _fleet_soc

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _esc_label(val):
    return str(val or "").replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _fmt_labels(labels):
    if not labels:
        return ""
    parts = [f'{k}="{_esc_label(v)}"' for k, v in labels.items()]
    return "{" + ",".join(parts) + "}"


def render_prometheus_metrics(fm):
    """Collect current control-plane gauges/counters and render Prometheus text format."""
    now = time.time()
    start_ts = float(getattr(fm, "SERVER_START_TIME", now) or now)
    uptime = max(0.0, round(now - start_ts, 3))

    lines = [
        "# HELP str8_fleet_uptime_seconds Control-plane process uptime in seconds.",
        "# TYPE str8_fleet_uptime_seconds gauge",
        f"str8_fleet_uptime_seconds {uptime}",
    ]

    # Agents breakdown (Rust heartbeats)
    active_rust = 0
    disconnected_rust = 0
    ttl = float(getattr(fm, "HEARTBEAT_TTL", 120) or 120)
    with _fleet_locks.STATE_LOCK:
        for hb in fm.HEARTBEATS.values():
            if not isinstance(hb, dict) or hb.get("revoked"):
                continue
            age = now - float(hb.get("last_seen", 0) or 0)
            if age < ttl:
                active_rust += 1
            else:
                disconnected_rust += 1

    lines.extend([
        "# HELP str8_fleet_agents Registered endpoint agents by type and connection status.",
        "# TYPE str8_fleet_agents gauge",
        f'str8_fleet_agents{_fmt_labels({"type": "rust", "status": "active"})} {active_rust}',
        f'str8_fleet_agents{_fmt_labels({"type": "rust", "status": "disconnected"})} {disconnected_rust}',
    ])

    # Ring buffer + SQLite event counts
    with _fleet_locks.EVENTS_LOCK:
        buffered_events = len(fm.EVENTS)

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "UNVERIFIED": 0, "INFO": 0}
    db_events_total = 0
    cmd_counts = {s: 0 for s in _fleet_soc.COMMAND_STATUSES}
    try:
        with closing(fm._db()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM events").fetchone()
            db_events_total = int(row[0] or 0) if row else 0
            for r in conn.execute("SELECT UPPER(COALESCE(severity, 'INFO')) AS sev, COUNT(*) AS cnt FROM events GROUP BY sev").fetchall():
                sv = str(r["sev"] or "INFO")
                if sv in sev_counts:
                    sev_counts[sv] = int(r["cnt"] or 0)
            for r in conn.execute("SELECT status, COUNT(*) AS cnt FROM commands GROUP BY status").fetchall():
                st = str(r["status"] or "")
                if st in cmd_counts:
                    cmd_counts[st] = int(r["cnt"] or 0)
    except Exception:
        pass

    lines.extend([
        "# HELP str8_fleet_events_buffered Events currently held in the in-memory ring buffer.",
        "# TYPE str8_fleet_events_buffered gauge",
        f"str8_fleet_events_buffered {buffered_events}",
        "# HELP str8_fleet_events_stored_total Total security events persisted in SQLite.",
        "# TYPE str8_fleet_events_stored_total gauge",
        f"str8_fleet_events_stored_total {db_events_total}",
        "# HELP str8_fleet_events_by_severity Persisted events grouped by severity.",
        "# TYPE str8_fleet_events_by_severity gauge",
    ])
    for sev, cnt in sev_counts.items():
        lines.append(f'str8_fleet_events_by_severity{_fmt_labels({"severity": sev})} {cnt}')

    lines.extend([
        "# HELP str8_fleet_commands Active response commands grouped by execution status.",
        "# TYPE str8_fleet_commands gauge",
    ])
    for st, cnt in cmd_counts.items():
        lines.append(f'str8_fleet_commands{_fmt_labels({"status": st})} {cnt}')

    # VirusTotal cache stats
    with _fleet_locks.VT_CACHE_LOCK:
        vt_size = len(fm.VT_CACHE)
        vt_stats = dict(fm.VT_CACHE_STATS)

    lines.extend([
        "# HELP str8_fleet_vt_cache_entries Number of cached VirusTotal hash entries.",
        "# TYPE str8_fleet_vt_cache_entries gauge",
        f"str8_fleet_vt_cache_entries {vt_size}",
        "# HELP str8_fleet_vt_cache_lookups_total Total VirusTotal cache lookups.",
        "# TYPE str8_fleet_vt_cache_lookups_total counter",
        f"str8_fleet_vt_cache_lookups_total {int(vt_stats.get('lookups', 0))}",
        "# HELP str8_fleet_vt_cache_hits_total Total VirusTotal cache hits.",
        "# TYPE str8_fleet_vt_cache_hits_total counter",
        f"str8_fleet_vt_cache_hits_total {int(vt_stats.get('hits', 0))}",
        "# HELP str8_fleet_vt_cache_misses_total Total VirusTotal cache misses.",
        "# TYPE str8_fleet_vt_cache_misses_total counter",
        f"str8_fleet_vt_cache_misses_total {int(vt_stats.get('misses', 0))}",
        "# HELP str8_fleet_vt_cache_stores_total Total VirusTotal cache writes.",
        "# TYPE str8_fleet_vt_cache_stores_total counter",
        f"str8_fleet_vt_cache_stores_total {int(vt_stats.get('stores', 0))}",
    ])

    cb = getattr(fm, "AI_CIRCUIT_BREAKER", None)
    cb_snap = cb.snapshot() if (cb is not None and hasattr(cb, "snapshot")) else {}
    cb_open = 1 if any(isinstance(v, dict) and v.get("open") for v in cb_snap.values()) else 0
    lines.extend([
        "# HELP str8_fleet_ai_circuit_breaker_open Whether any AI provider circuit breaker is currently open (1=open, 0=closed).",
        "# TYPE str8_fleet_ai_circuit_breaker_open gauge",
        f"str8_fleet_ai_circuit_breaker_open {cb_open}",
    ])
    if cb_snap:
        lines.extend([
            "# HELP str8_fleet_ai_circuit_breaker_provider_open Circuit breaker state per AI provider (1=open, 0=closed).",
            "# TYPE str8_fleet_ai_circuit_breaker_provider_open gauge",
        ])
        for prov, st in sorted(cb_snap.items()):
            val = 1 if (isinstance(st, dict) and st.get("open")) else 0
            lines.append(f'str8_fleet_ai_circuit_breaker_provider_open{_fmt_labels({"provider": prov})} {val}')

    return "\n".join(lines) + "\n"
