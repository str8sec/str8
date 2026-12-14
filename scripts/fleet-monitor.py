#!/usr/bin/env python3
"""Fleet Monitor 100 PC — custom monitoring untuk arahan dospem (custom Go/Rust, bukan Wazuh Dashboard berat).

Poll Wazuh API untuk agent Wazuh (001,002) + terima heartbeat dari soar-agent Rust (003..N)
via POST /api/heartbeat. Serve HTML dashboard single-pane untuk 100 workstation.

Endpoints:
  GET  /              -> HTML dashboard (auto-refresh 5s, Lucide icons, no emoji)
  GET  /api/fleet     -> JSON fleet status
  GET  /api/events/history?since=&until=&source=all -> riwayat event (SQLite + Wazuh Indexer)
  POST /api/heartbeat -> {"id":"003","name":"rust-agent-ravi","ip":"100.95.198.108","version":"0.1.0"} -> 200
  GET  /healthz       -> 200 ok (untuk docker healthcheck)

Tanpa deps tambahan (stdlib only). Jalankan: python3 scripts/fleet-monitor.py
Docker: python:3.12-alpine + mount scripts/fleet-monitor.py + env .env

ponytail: sengaja tidak pakai FastAPI/Flask — satu file, 3 tugas (poll Wazuh, terima heartbeat, serve HTML).
Upgrade path: ganti http.server dengan FastAPI + Prometheus kalau butuh Grafana (ROADMAP.md:92 E).
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import parse_qs, urlparse

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from fleet import ai_providers as _fleet_ai  # noqa: E402
from fleet import api_keys as _fleet_api_keys  # noqa: E402
from fleet import enrollment as _fleet_enroll  # noqa: E402
from fleet import http_routes as _fleet_routes  # noqa: E402
from fleet import indexer as _fleet_indexer  # noqa: E402
from fleet import installers as _fleet_installers  # noqa: E402
from fleet import locks as _fleet_locks  # noqa: E402
from fleet import scan_enrichment as _fleet_scan  # noqa: E402
from fleet import security as _fleet_sec  # noqa: E402
from fleet import settings_store as _fleet_settings  # noqa: E402
from fleet import soc_ops as _fleet_soc  # noqa: E402
from fleet import totp as _fleet_totp  # noqa: E402
from fleet import users_cf as _fleet_users  # noqa: E402

AI_CIRCUIT_BREAKER = _fleet_sec.AiCircuitBreaker()
_STATE_LAST_SAVE = 0.0
_STATE_SAVE_MIN_INTERVAL = 5.0
_API_KEY_LAST_TOUCH = {}
_LOGIN_ATTEMPTS = {}
_LOGIN_LOCK = threading.Lock()
_CF_SYNC_THREAD = None


# Load .env jika ada (untuk jalan di host tanpa docker env_file)
def _load_dotenv():
    for p in [".env", os.path.join(os.path.dirname(__file__), "..", ".env")]:
        if os.path.exists(p):
            try:
                with open(p) as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        if k not in os.environ:
                            os.environ[k] = v
            except Exception:
                pass
            break


_load_dotenv()

FLEET_COMMAND_TOKEN = os.environ.get("FLEET_COMMAND_TOKEN", "").strip()
try:
    FLEET_AGENT_POLL_TOKENS = json.loads(
        os.environ.get("FLEET_AGENT_POLL_TOKENS_JSON", "{}")
    )
except json.JSONDecodeError:
    FLEET_AGENT_POLL_TOKENS = {}
MIN_RUNTIME_SECRET_LENGTH = 32
COMMAND_BODY_MAX = 8 * 1024
COMMAND_AGENT_MAX = 64
COMMAND_TARGET_MAX = 4096
COMMANDS_MAX_AGENTS = 1000

WITA = timezone(timedelta(hours=8))

_INSECURE = ssl.create_default_context()
_INSECURE.check_hostname = False
_INSECURE.verify_mode = ssl.CERT_NONE

# In-memory heartbeat store: id -> {name, ip, version, last_seen, last_hash, quarantine_count}
HEARTBEATS = {}
HEARTBEAT_TTL = (
    120  # detik, lewat ini dianggap disconnected (2x interval heartbeat 60s)
)

# Ring buffer event (max 200): alert file dari agent / n8n webhook-log
EVENTS = []
EVENTS_MAX = 200

# Riwayat event durable (SQLite) untuk view "minggu/bulan/custom" dashboard.
# Ring EVENTS di atas hanya 200 & hilang saat restart; event pipeline SOAR
# (dari /webhook-log + heartbeat) disimpan ke SQLite supaya bisa dikueri per
# rentang waktu. ponytail: sqlite3 stdlib, satu file; tanpa ORM.
EVENTS_DB = os.environ.get(
    "FLEET_EVENTS_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), ".fleet-events.db"),
)
EVENTS_RETENTION_DAYS = int(os.environ.get("FLEET_EVENTS_RETENTION_DAYS", "90") or 90)
EVENTS_MAX_ROWS = int(os.environ.get("FLEET_EVENTS_MAX_ROWS", "200000") or 200000)
EVENTS_PRUNE_EVERY = 100  # prune tiap N insert (hindari thread terpisah)
_events_insert_count = 0
_EVENT_STATS_CACHE = {
    "ts": 0,
    "total": 0,
    "all_time": 0,
    "severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "UNVERIFIED": 0, "INFO": 0},
}
_EVENT_STATS_TTL = 10  # detik (hindari SQLite scan tiap 5s poll)

# Wazuh Indexer (OpenSearch) untuk riwayat penuh alert Wazuh historis (semua
# rule, bukan cuma yang lewat pipeline). Kosong = source indexer nonaktif
# (endpoint tetap jalan, hanya SQLite). fleet-monitor host-net -> 127.0.0.1:9200.
INDEXER_URL = os.environ.get("WAZUH_INDEXER_URL", "https://127.0.0.1:9200").rstrip("/")
INDEXER_USER = os.environ.get("WAZUH_INDEXER_USER", "admin")
INDEXER_PASS = os.environ.get("WAZUH_INDEXER_PASS", "").strip()
INDEXER_INDEX = os.environ.get("WAZUH_INDEXER_INDEX", "wazuh-alerts-*")
INDEXER_SEARCH_MAX = 1000
HISTORY_DEFAULT_LIMIT = 100
HISTORY_MAX_LIMIT = 10000

# Command queue per agent (aksi dari dashboard, di-poll agent via GET):
# id -> [{action: quarantine|sinkhole|scan, target, ts, by}]
# ponytail: tanpa DB/antrean persisten; perintah hilang saat fleet-monitor
# restart. Upgrade path: persist ke sqlite/redis kalau butuh durability.
COMMANDS = {}
COMMANDS_MAX = 20

# History metrics per agent untuk grafik (ring buffer, 60 titik @60s = 1 jam).
# ponytail: in-memory saja; hilang saat restart. Upgrade: TSDB kalau perlu.
METRICS = {}
METRICS_MAX = 60

# Claim-check dedup untuk n8n lapis-2 (node Dedup Alert): key -> ts pertama
# terlihat. Single-threaded HTTPServer jadi check-and-set atomik alami.
# ponytail: in-memory saja (restart = lupa, wajar untuk window menit);
# entri tua dibersihkan tiap hit. Upgrade: redis SETNX kalau multi-replika.
SEEN = {}

# Scan on-demand: agent walk folder pilihan -> hash -> POST /api/scan-result.
# Laporan RINGKASAN per agent (bukan alert per-file) supaya Telegram & dedup
# n8n tidak kebanjiran. id -> {path, scanned, new_hashes, known_hashes, files[]}.
SCAN_RESULTS = {}
SCAN_HISTORY = []
SCAN_HISTORY_MAX = 50
SCAN_FILES_MAX = 2000
_SCAN_GENERATIONS = {}
# Cache-first: memori hash yang sudah pernah terlihat (event/scan) -> hitung
# "baru" vs "sudah dikenal" tanpa re-analisis. In-memory; restart = lupa
# (pola SEEN/METRICS). Upgrade: persist/sqlite kalau butuh lintas-restart.
KNOWN_HASHES = {}
KNOWN_HASHES_MAX = 200000

# Cache verdict VirusTotal (dipakai node n8n "Cek Cache VT" lewat
# POST /api/vt-cache/lookup). Alasan: kuota VT free 4 req/menit, sedangkan burst
# 100 PC dengan hash SAMA = 100 panggilan VT kalau tiap alert memanggil sendiri
# (dedup /api/seen ber-key per-agent, jadi tidak menolong untuk kasus ini).
# Key = hash (bukan per-agent) -> hash sama cukup 1 panggilan VT.
# TTL diferensial (ROADMAP B): verdict berubah seiring waktu -> yang bersih /
# tidak-dikenal kadaluwarsa lebih cepat daripada yang confirmed malicious.
# ponytail: dict + file JSON (pola STATE_FILE), bukan redis; dipersist karena
# restart container (deploy) tidak perlu membuang cache yang masih berlaku.
VT_CACHE = {}
VT_CACHE_MAX = 20000
VT_TTL_MALICIOUS = 7 * 86400
VT_TTL_CLEAN = 86400
VT_TTL_UNKNOWN = 6 * 3600
VT_SAVE_MIN_INTERVAL = 30  # detik; hindari menulis 20k entri tiap store
VT_CACHE_STATS = {"lookups": 0, "hits": 0, "misses": 0, "stores": 0}
_vt_last_save = 0.0

# Cache Wazuh agents
WAZUH_CACHE = {"data": [], "fetched_at": 0}
WAZUH_TTL = 30

# Roster heartbeat di-persist ke disk: tanpa ini, restart fleet-monitor
# menghapus agent yang sedang OFFLINE dari daftar (padahal cuma disconnect,
# mesinnya mati sementara) -> "list agent berkurang" tiap habis restart.
# ponytail: JSON sederhana (bukan DB); cukup untuk roster <= ratusan agent.
STATE_FILE = os.environ.get(
    "FLEET_STATE_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), ".fleet-state.json"),
)
STATE_MAX_AGE = 30 * 86400  # buang entri lebih tua dari 30 hari

# File cache VT mengikuti direktori state (volume ./state di compose), jadi
# ikut persisten tanpa volume baru.
VT_CACHE_FILE = os.environ.get(
    "FLEET_VT_CACHE_FILE",
    os.path.join(os.path.dirname(STATE_FILE), ".fleet-vt-cache.json"),
)
CONTAINER_STATS_FILE = os.environ.get(
    "FLEET_CONTAINER_STATS_FILE",
    os.path.join(os.path.dirname(STATE_FILE) or ".", "container-stats.json"),
)
CONTAINER_STATS_MAX_AGE_SECS = int(os.environ.get("FLEET_CONTAINER_STATS_MAX_AGE_SECS", "180"))
CONTAINER_STATS_MAX_BYTES = 64 * 1024


def _read_container_stats():
    """Baca snapshot konsumsi memori container Docker yang ditulis collector host."""
    try:
        with open(CONTAINER_STATS_FILE, encoding="utf-8") as f:
            raw = f.read(CONTAINER_STATS_MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError:
        return None
    if len(raw) > CONTAINER_STATS_MAX_BYTES:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    updated_raw = str(data.get("updated_at") or "").strip()
    if not updated_raw:
        return None
    try:
        ts_str = updated_raw[:-1] + "+00:00" if updated_raw.endswith("Z") else updated_raw
        updated_dt = datetime.fromisoformat(ts_str)
        if updated_dt.tzinfo is None:
            updated_dt = updated_dt.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - updated_dt).total_seconds()
    except ValueError:
        return None
    if age > CONTAINER_STATS_MAX_AGE_SECS or age < -60:
        return None

    raw_containers = data.get("containers")
    if not isinstance(raw_containers, dict):
        return None
    containers = {}
    for name, item in list(raw_containers.items())[:64]:
        if not isinstance(name, str) or not isinstance(item, dict):
            continue
        clean_name = name.strip()[:128]
        if not clean_name:
            continue
        try:
            used_mb = round(float(item.get("mem_used_mb", 0) or 0), 1)
            limit_mb = round(float(item.get("mem_limit_mb", 0) or 0), 1)
            mem_pct = round(float(item.get("mem_pct", 0) or 0), 1)
            cpu_pct = round(float(item.get("cpu_pct", 0) or 0), 1)
        except (TypeError, ValueError):
            continue
        if used_mb < 0 or limit_mb < 0 or mem_pct < 0:
            continue
        containers[clean_name] = {
            "mem_used_mb": used_mb,
            "mem_limit_mb": limit_mb,
            "mem_pct": mem_pct,
            "cpu_pct": cpu_pct,
        }
    return {"updated_at": updated_raw, "containers": containers}


def _load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception as e:
        print(f"state file rusak, abaikan: {e}", flush=True)
        return
    cutoff = time.time() - STATE_MAX_AGE
    hbs = data.get("heartbeats", {})
    if isinstance(hbs, dict):
        with _fleet_locks.STATE_LOCK:
            for k, v in hbs.items():
                if isinstance(v, dict) and not v.get("revoked") and v.get("last_seen", 0) >= cutoff:
                    HEARTBEATS[str(k)] = v
    print(f"state dimuat: {len(HEARTBEATS)} heartbeat dari {STATE_FILE}", flush=True)


def _secret_is_valid(value):
    return len(value) >= MIN_RUNTIME_SECRET_LENGTH and not value.lower().startswith(
        ("your-", "isi-dengan", "replace-", "generate-")
    )


def _validate_runtime_secrets():
    missing = []
    if not _secret_is_valid(FLEET_COMMAND_TOKEN):
        missing.append("FLEET_COMMAND_TOKEN")
    if not isinstance(FLEET_AGENT_POLL_TOKENS, dict) or not FLEET_AGENT_POLL_TOKENS:
        missing.append("FLEET_AGENT_POLL_TOKENS_JSON")
    else:
        seen_tokens = set()
        for agent_id, token in FLEET_AGENT_POLL_TOKENS.items():
            if (
                not _valid_agent_id(str(agent_id))
                or not isinstance(token, str)
                or not _secret_is_valid(token)
            ):
                missing.append(f"token agent {agent_id}")
            if str(token) in seen_tokens:
                missing.append(f"token agent duplikat {agent_id}")
            seen_tokens.add(str(token))
            if _secret_is_valid(FLEET_COMMAND_TOKEN) and hmac.compare_digest(
                FLEET_COMMAND_TOKEN, str(token)
            ):
                missing.append(f"token agent {agent_id} sama dengan command token")
    if missing:
        raise RuntimeError("runtime secret belum valid: " + ", ".join(missing))


def _bearer_matches(headers, expected):
    if not _secret_is_valid(expected):
        return False
    value = headers.get("Authorization", "")
    if not value.startswith("Bearer "):
        return False
    try:
        return hmac.compare_digest(value[7:].strip(), expected)
    except (TypeError, UnicodeEncodeError):
        return False


def _valid_agent_id(value):
    return bool(re.fullmatch(rf"[A-Za-z0-9._-]{{1,{COMMAND_AGENT_MAX}}}", value))


def _valid_path_target(value):
    if not value or len(value) > COMMAND_TARGET_MAX:
        return False
    if any(ord(char) < 32 for char in value):
        return False
    if value.startswith(("//", "\\\\")):
        return False
    posix = PurePosixPath(value.replace("\\", "/"))
    windows = PureWindowsPath(value)
    if ".." in posix.parts or ".." in windows.parts:
        return False
    if not (value.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", value)):
        return False
    driveless = value[2:] if re.match(r"^[A-Za-z]:", value) else value
    return ":" not in driveless


def _valid_domain_target(value):
    domain = value.rstrip(".").lower()
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        pass
    labels = domain.split(".")
    return all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    )


def _read_command_body(handler):
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError as exc:
        raise ValueError("Content-Length tidak valid") from exc
    if length < 0:
        raise ValueError("Content-Length tidak valid")
    if length > COMMAND_BODY_MAX:
        raise OverflowError("body command terlalu besar")
    raw = handler.rfile.read(length) if length else b"{}"
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise TypeError("body command harus object")
    return value


def _validate_command(value):
    agent_id = str(value.get("agent_id", "")).strip()
    action = str(value.get("action", "")).strip()
    target = str(value.get("target", "")).strip()
    actor = str(value.get("by", "dashboard")).strip() or "dashboard"
    if not _valid_agent_id(agent_id):
        raise ValueError("agent_id tidak valid")
    if action in ("quarantine", "scan", "restore"):
        if not _valid_path_target(target):
            raise ValueError(f"target {action} harus path absolut tanpa traversal")
        if action == "quarantine" and _fleet_sec.is_protected_path(target):
            raise ValueError("target quarantine tidak boleh menyentuh path sistem/agen")
    elif action in ("sinkhole", "unsinkhole"):
        if not _valid_domain_target(target):
            raise ValueError(f"target {action} harus domain valid")
        if action == "sinkhole" and _fleet_sec.is_protected_domain(target):
            raise ValueError("target sinkhole tidak boleh memblokir domain kritis/infrastruktur")
    else:
        raise ValueError("action harus quarantine|sinkhole|unsinkhole|scan|restore")
    if len(actor) > 64 or any(ord(char) < 32 for char in actor):
        raise ValueError("by tidak valid")
    return {"agent_id": agent_id, "action": action, "target": target, "by": actor}


def _save_state(force=False):
    global _STATE_LAST_SAVE
    now = time.time()
    with _fleet_locks.STATE_LOCK:
        if not force and (now - _STATE_LAST_SAVE < _STATE_SAVE_MIN_INTERVAL):
            return
        _STATE_LAST_SAVE = now
        snapshot = {"heartbeats": dict(HEARTBEATS)}
    try:
        _fleet_locks.atomic_write_json(STATE_FILE, snapshot)
    except Exception as e:
        print(f"gagal simpan state: {e}", flush=True)


def _is_hex_hash(h):
    """Hash VT yang sah: md5/sha1/sha256 (hex 32/40/64). Selain itu ditolak."""
    return len(h) in (32, 40, 64) and all(c in "0123456789abcdef" for c in h)


def _vt_ttl_secs(malicious, known):
    """TTL diferensial: bersih/tidak-dikenal lebih cepat kadaluwarsa (verdict
    berubah seiring waktu), confirmed malicious boleh lama."""
    if malicious >= 1:
        return VT_TTL_MALICIOUS
    return VT_TTL_CLEAN if known else VT_TTL_UNKNOWN


def _vt_cache_load():
    try:
        with open(VT_CACHE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception as e:
        print(f"vt-cache rusak, abaikan: {e}", flush=True)
        return
    now = time.time()
    entries = data.get("entries", {})
    if isinstance(entries, dict):
        with _fleet_locks.VT_CACHE_LOCK:
            for h, v in entries.items():
                if isinstance(v, dict) and now - v.get("stored_at", 0) < v.get("ttl", 0):
                    VT_CACHE[str(h)] = v
    print(
        f"vt-cache dimuat: {len(VT_CACHE)} entri dari {VT_CACHE_FILE}",
        flush=True,
    )


def _vt_cache_save():
    """Persist cache (di-throttle) secara atomic dan thread-safe."""
    global _vt_last_save
    now = time.time()
    with _fleet_locks.VT_CACHE_LOCK:
        if now - _vt_last_save < VT_SAVE_MIN_INTERVAL:
            return
        _vt_last_save = now
        snapshot = {"entries": dict(VT_CACHE)}
    try:
        _fleet_locks.atomic_write_json(VT_CACHE_FILE, snapshot)
    except Exception as e:
        print(f"gagal simpan vt-cache: {e}", flush=True)


def _vt_cache_prune(now):
    with _fleet_locks.VT_CACHE_LOCK:
        for h in [
            h for h, v in list(VT_CACHE.items()) if now - v.get("stored_at", 0) >= v.get("ttl", 0)
        ]:
            VT_CACHE.pop(h, None)
        if len(VT_CACHE) > VT_CACHE_MAX:
            oldest = sorted(VT_CACHE.items(), key=lambda kv: kv[1].get("stored_at", 0))
            for h, _ in oldest[: len(VT_CACHE) - VT_CACHE_MAX]:
                VT_CACHE.pop(h, None)


def _collect_background_tasks(fleet_agents):
    """Kumpulkan ringkasan perintah aktif (queued/delivered) dan scan/AI analysis untuk Bell notification."""
    name_map = {str(a.get("id", "")): str(a.get("name") or a.get("id", "")) for a in (fleet_agents or [])}
    items = []
    now_epoch = time.time()
    recent_cutoff = now_epoch - 1800.0
    try:
        with closing(_db()) as conn, conn:
            _fleet_soc.expire_stale_commands_conn(conn, now_epoch=now_epoch)
            rows = conn.execute(
                """SELECT id, agent_id, action, target, status, created_at, completed_at, output, created_epoch
                FROM commands
                WHERE status IN ('queued', 'delivered')
                   OR (status IN ('succeeded', 'failed') AND created_epoch >= ?)
                ORDER BY created_epoch DESC
                LIMIT 12""",
                (recent_cutoff,),
            ).fetchall()
        for r in rows:
            aid = str(r["agent_id"] or "")
            st = str(r["status"] or "")
            act = str(r["action"] or "")
            tgt = str(r["target"] or "")
            if st == "queued":
                detail = "Menunggu agent poll..."
            elif st == "delivered":
                detail = "Sedang dijalankan agent..."
            elif st == "succeeded":
                detail = str(r["output"] or "Selesai dijalankan")[:100]
            else:
                detail = str(r["output"] or "Gagal dijalankan")[:100]
            items.append(
                {
                    "id": str(r["id"] or ""),
                    "kind": act,
                    "agent_id": aid,
                    "agent_name": name_map.get(aid, aid),
                    "target": tgt,
                    "status": st,
                    "detail": detail,
                    "ts": str(r["completed_at"] or r["created_at"] or ""),
                    "active": st in ("queued", "delivered"),
                }
            )
    except Exception:
        pass

    with _fleet_locks.SCAN_LOCK:
        scans_snap = [
            {k: v for k, v in s.items() if k != "files"}
            for s in SCAN_RESULTS.values()
        ]
    for sc in scans_snap:
        aid = str(sc.get("agent_id") or "")
        aname = str(sc.get("agent_name") or name_map.get(aid, aid))
        st = str(sc.get("analysis_status") or "")
        fin = str(sc.get("finished") or "")
        is_running = st == "running"
        is_recent = False
        if fin:
            try:
                dt = datetime.fromisoformat(fin.replace("Z", "+00:00"))
                is_recent = dt.timestamp() >= recent_cutoff
            except Exception:
                is_recent = False
        if not is_running and not is_recent:
            continue
        ai = sc.get("ai_triage") or {}
        if is_running:
            detail = "Menganalisis Threat Intel & AI Reasoning..."
        elif st == "done" and isinstance(ai, dict) and ai.get("verdict"):
            detail = f"{sc.get('scanned', 0)} file dipindai · AI: {ai.get('verdict')}"
        else:
            detail = f"{sc.get('scanned', 0)} file dipindai"
        items.append(
            {
                "id": f"ai-scan-{aid}",
                "kind": "scan_analysis",
                "agent_id": aid,
                "agent_name": aname,
                "target": str(sc.get("path") or ""),
                "status": "running" if is_running else st,
                "detail": detail,
                "ts": fin,
                "active": is_running,
            }
        )

    items.sort(key=lambda x: (0 if x.get("active") else 1, str(x.get("ts") or "")), reverse=False)
    # Sort descending by timestamp within active vs completed groups
    active_items = sorted([x for x in items if x.get("active")], key=lambda x: str(x.get("ts") or ""), reverse=True)
    done_items = sorted([x for x in items if not x.get("active")], key=lambda x: str(x.get("ts") or ""), reverse=True)
    combined = (active_items + done_items)[:10]
    return {
        "running_count": len(active_items),
        "items": combined,
    }


def _resolve_orchestrator_health_cfg(environ=None):
    """Tentukan health URL orchestrator (ORCHESTRATOR_HEALTH_URL / SOAR_FLOW_BASE_URL / N8N_HEALTH_URL) dan nama engine."""
    env = os.environ if environ is None else environ
    explicit_health = env.get("ORCHESTRATOR_HEALTH_URL", "").strip()
    soar_flow_base = env.get("SOAR_FLOW_BASE_URL", "").strip()
    n8n_health = env.get("N8N_HEALTH_URL", "").strip()
    explicit_engine = env.get("ORCHESTRATOR_ENGINE", "").strip().lower()

    if explicit_engine in ("soar-flow", "n8n"):
        engine = explicit_engine
    elif soar_flow_base:
        engine = "soar-flow"
    else:
        engine = "n8n"

    if explicit_health:
        url = explicit_health
    elif explicit_engine == "n8n":
        url = n8n_health or "http://127.0.0.1:5678/healthz"
    elif soar_flow_base:
        url = f"{soar_flow_base.rstrip('/')}/healthz"
    elif explicit_engine == "soar-flow":
        url = "http://127.0.0.1:7700/healthz"
    elif n8n_health:
        url = n8n_health
    else:
        url = "http://127.0.0.1:5678/healthz"
    return url, engine


def _cfg():
    # ponytail: default 127.0.0.1 untuk host, docker-compose akan override via env_file/host.docker.internal jika perlu
    orch_url, orch_engine = _resolve_orchestrator_health_cfg()
    return {
        "wazuh_url": os.environ.get("WAZUH_API_URL", "https://127.0.0.1:55000").rstrip(
            "/"
        ),
        "wazuh_user": os.environ.get("WAZUH_API_USER", "wazuh-wui"),
        "wazuh_pass": os.environ.get("WAZUH_API_PASS", ""),
        "n8n_url": orch_url,
        "orchestrator_engine": orch_engine,
        "gemini_key": os.environ.get("GEMINI_API_KEY", ""),
        "port": int(os.environ.get("FLEET_PORT", "8080")),
    }


def _get(url, headers=None, timeout=10):
    req = urllib.request.Request(url, headers=headers or {})
    return urllib.request.urlopen(req, timeout=timeout, context=_INSECURE)


_HEALTH_CACHE = {}
_HEALTH_CACHE_TTL = 15  # detik (hindari blocking HTTP connection tiap poll dashboard)


def check_http(url, timeout=3):
    now = time.time()
    cached = _HEALTH_CACHE.get(url)
    if cached and now - cached["ts"] < _HEALTH_CACHE_TTL:
        return cached["ok"]
    try:
        with _get(url, timeout=timeout) as r:
            ok = 200 <= r.status < 300
    except Exception:
        ok = False
    _HEALTH_CACHE[url] = {"ok": ok, "ts": now}
    return ok


def _fetch_wazuh_once(base_url, cfg):
    auth = base64.b64encode(
        f"{cfg['wazuh_user']}:{cfg['wazuh_pass']}".encode()
    ).decode()
    with _get(
        f"{base_url}/security/user/authenticate",
        headers={"Authorization": f"Basic {auth}"},
    ) as r:
        token = json.load(r)["data"]["token"]
    with _get(
        f"{base_url}/agents?select=id,name,status,ip,version,dateAdd,lastKeepAlive,os.name,os.version,os.platform&limit=500",
        headers={"Authorization": f"Bearer {token}"},
    ) as r:
        return json.load(r)["data"]["affected_items"]


def _short_os(a):
    """Ringkas objek os Wazuh API jadi 'windows 10 ...' / 'linux ...'."""
    osv = a.get("os") or {}
    if isinstance(osv, dict):
        plat = osv.get("platform", "") or ""
        name = osv.get("name", "") or ""
        ver = osv.get("version", "") or ""
        s = " ".join(x for x in (plat, name, ver) if x).strip()
        return s or "unknown"
    return str(osv) if osv else "unknown"


def fetch_wazuh_agents(cfg):
    if not _wazuh_enabled():
        return []
    now = time.time()
    with _fleet_locks.WAZUH_LOCK:
        if now - WAZUH_CACHE["fetched_at"] < WAZUH_TTL and WAZUH_CACHE["data"]:
            return list(WAZUH_CACHE["data"])
        cached_fallback = list(WAZUH_CACHE["data"])
    urls = [cfg["wazuh_url"]]
    if "127.0.0.1" in cfg["wazuh_url"]:
        urls.append(cfg["wazuh_url"].replace("127.0.0.1", "host.docker.internal"))
    elif "host.docker.internal" in cfg["wazuh_url"]:
        urls.append(cfg["wazuh_url"].replace("host.docker.internal", "127.0.0.1"))
    last_err = None
    for url in urls:
        try:
            agents = _fetch_wazuh_once(url, cfg)
            if not agents:
                print(
                    f"wazuh API {url} balik 0 agent, keep cache {len(cached_fallback)}",
                    flush=True,
                )
                continue
            with _fleet_locks.WAZUH_LOCK:
                WAZUH_CACHE["data"] = agents
                WAZUH_CACHE["fetched_at"] = now
            return list(agents)
        except Exception as e:
            last_err = e
            continue
    print(f"wazuh fetch error: {last_err}", flush=True)
    return cached_fallback


def build_fleet(cfg):
    wazuh_agents = fetch_wazuh_agents(cfg)
    now = time.time()
    now_wita = datetime.now(WITA).isoformat()

    fleet = []
    for a in wazuh_agents:
        fleet.append(
            {
                "id": a.get("id", "?"),
                "name": a.get("name", "?"),
                "type": "wazuh",
                "status": a.get("status", "unknown"),
                "ip": a.get("ip", "-"),
                "version": a.get("version", "-"),
                "lastKeepAlive": a.get("lastKeepAlive", "-"),
                "regDate": a.get("dateAdd", "-"),
                "os": _short_os(a),
                "binary": "50 MB",
                "ram": "~50 MB",
            }
        )

    with _fleet_locks.STATE_LOCK:
        hb_items = list(HEARTBEATS.items())
    for hid, hb in hb_items:
        if hb.get("revoked"):
            continue
        age = now - hb["last_seen"]
        status = "active" if age < HEARTBEAT_TTL else "disconnected"
        existing = next((x for x in fleet if x["id"] == hid), None)
        entry = {
            "id": hid,
            "name": hb.get("name", f"rust-agent-{hid}"),
            "type": "rust",
            "os": hb.get("os", "unknown"),
            "status": status,
            "ip": hb.get("ip", "-"),
            "version": hb.get("version", "0.1.0"),
            "lastKeepAlive": datetime.fromtimestamp(hb["last_seen"], WITA).isoformat(),
            "regDate": datetime.fromtimestamp(hb["first_seen"], WITA).isoformat()
            if hb.get("first_seen")
            else "-",
            "last_hash": hb.get("last_hash", "-")[:12] + "..."
            if hb.get("last_hash")
            else "-",
            "watch_paths": hb.get("watch_paths", []),
            "binary": "5.3 MB",
            "ram": "5.2 MB",
            "age_sec": int(age),
            "cpu_pct": hb.get("cpu_pct", 0),
            "ram_gb": hb.get("ram_gb", {}),
        }
        if existing:
            fleet = [e for e in fleet if e["id"] != hid]
        fleet.append(entry)

    fleet.sort(key=lambda x: x["id"])

    risk_map = _fleet_soc.compute_agent_risk_map(_db, window_days=7)
    risk_summary = {"high": 0, "medium": 0, "low": 0}
    for item in fleet:
        risk_info = risk_map.get(item["id"]) or _fleet_soc.default_agent_risk(window_days=7)
        item["risk"] = risk_info
        lvl = risk_info.get("level", "low")
        if lvl in risk_summary:
            risk_summary[lvl] += 1

    has_gemini = bool(cfg.get("gemini_key"))
    misp_url = os.environ.get("MISP_HEALTH_URL", "http://127.0.0.1:8090/healthz")
    alert_log_url = os.environ.get("ALERT_LOG_HEALTH_URL", "http://127.0.0.1:8091/healthz")
    wazuh_enabled = _wazuh_enabled()
    indexer_ok = (
        check_http(f"{INDEXER_URL}/healthz")
        if (not wazuh_enabled and _indexer_enabled())
        else ((len(wazuh_agents) > 0) if wazuh_enabled else False)
    )
    indexer_engine = (
        "soar-indexer-rs"
        if (not wazuh_enabled and _indexer_enabled())
        else ("opensearch" if wazuh_enabled else "disabled")
    )
    health = {
        "n8n": check_http(cfg["n8n_url"]),
        "orchestrator_engine": cfg.get("orchestrator_engine", "n8n"),
        "gemini": has_gemini,
        "wazuh_enabled": wazuh_enabled,
        "wazuh_api": (len(wazuh_agents) > 0) if wazuh_enabled else False,
        "indexer": indexer_ok,
        "indexer_engine": indexer_engine,
        "misp": check_http(misp_url),
        "alert_log": check_http(alert_log_url),
        "ai_circuit_breaker": AI_CIRCUIT_BREAKER.snapshot(),
        "container_stats": _read_container_stats(),
        "tasks": _collect_background_tasks(fleet),
    }

    # Severity summary dan total event 24 jam terakhir (selaras dengan status operasional realtime)
    now_ts = time.time()
    if now_ts - _EVENT_STATS_CACHE["ts"] < _EVENT_STATS_TTL:
        events_total = _EVENT_STATS_CACHE["total"]
        events_all = _EVENT_STATS_CACHE.get("all_time", events_total)
        sev_counts = dict(_EVENT_STATS_CACHE["severity"])
    else:
        since_24h = (
            (datetime.now(timezone.utc) - timedelta(hours=24))
            .isoformat()
            .replace("+00:00", "Z")
        )
        events_total = 0
        events_all = 0
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "UNVERIFIED": 0, "INFO": 0}
        try:
            with closing(_db()) as conn:
                row_24h = conn.execute(
                    "SELECT count(*) FROM events WHERE source = 'soar' AND ts >= ?",
                    (since_24h,),
                ).fetchone()
                if row_24h and row_24h[0] is not None:
                    events_total = int(row_24h[0])
                cur = conn.execute(
                    "SELECT severity, count(*) FROM events WHERE source = 'soar' AND ts >= ? GROUP BY severity",
                    (since_24h,),
                )
                for r in cur.fetchall():
                    sev = (r[0] or "INFO").upper()
                    if sev in sev_counts:
                        sev_counts[sev] += r[1]
                row_all = conn.execute("SELECT count(*) FROM events WHERE source = 'soar'").fetchone()
                if row_all and row_all[0] is not None:
                    events_all = int(row_all[0])
                _EVENT_STATS_CACHE["total"] = events_total
                _EVENT_STATS_CACHE["all_time"] = events_all
                _EVENT_STATS_CACHE["severity"] = dict(sev_counts)
                _EVENT_STATS_CACHE["ts"] = now_ts
        except Exception:
            events_total = 0
            events_all = len(EVENTS)
            for ev in EVENTS:
                ev_ts = _to_utc_iso(ev.get("ts"))
                if ev_ts >= since_24h:
                    events_total += 1
                    sev = (ev.get("severity") or "INFO").upper()
                    if sev in sev_counts:
                        sev_counts[sev] += 1
    active = sum(1 for a in fleet if a["status"] == "active")
    rust_count = sum(1 for a in fleet if a["type"] == "rust")
    wazuh_count = sum(1 for a in fleet if a["type"] == "wazuh")

    return {
        "generated_at": now_wita,
        "health": health,
        "stats": {
            "total": len(fleet),
            "active": active,
            "disconnected": len(fleet) - active,
            "rust": rust_count,
            "wazuh": wazuh_count,
            "capacity_demo": "100 workstation ready (scalable, hash-only 1-2 KB per event)",
            "events_total": events_total,
            "events_all_time": events_all,
            "severity": sev_counts,
            "risk_summary": risk_summary,
        },
        "agents": fleet,
    }


HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>SOAR Control Plane API</title></head>
<body style="font-family:system-ui,sans-serif;max-width:680px;margin:48px auto;padding:0 16px;color:#1a1c21;">
  <h1>SOAR Fleet Control Plane API</h1>
  <p>This service provides the authenticated backend API for the SOAR Dashboard and Endpoint Agents.</p>
  <p>Health endpoint: <code>GET /healthz</code>. Use the Next.js Dashboard UI for interactive SOC operations.</p>
</body>
</html>
"""

def _to_utc_iso(value):
    """Normalisasi ts apa pun (WITA +08:00, Z, Wazuh +0000, epoch) -> UTC 'Z'.

    Penting: kolom `ts` di SQLite dibandingkan sebagai string, jadi semua
    sumber harus format kanonik yang sama supaya urut & filter rentang benar.
    """
    if not value:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    v = str(value).strip()
    if re.fullmatch(r"\d{10,13}", v):
        n = int(v)
        if n > 10**12:
            n /= 1000
        return (
            datetime.fromtimestamp(n, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    try:
        s = v.replace("Z", "+00:00")
        m = re.search(r"([+-]\d{2})(\d{2})$", s)  # Wazuh: +0000 tanpa colon
        if m and ":" not in s[-6:]:
            s = s[:-5] + m.group(1) + ":" + m.group(2)
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        return v


def _event_row(ev):
    """Bentuk satu baris tabel events dari dict event (immutable, default aman)."""
    return (
        ev.get("id") or uuid.uuid4().hex,
        _to_utc_iso(ev.get("ts")),
        ev.get("agent", "-"),
        str(ev.get("agent_id", "-")),
        ev.get("path", "-"),
        ev.get("hash", ""),
        (ev.get("severity") or "INFO"),
        ev.get("status", "alerted"),
        ev.get("ai", ""),
        ev.get("url", ""),
        ev.get("verdict", ""),
        str(ev.get("rule_id", "")),
        ev.get("rule_level"),
        ev.get("rule_desc", ""),
        ev.get("source", "soar"),
        str(ev.get("size") or ""),
        str(ev.get("perm") or ""),
        str(ev.get("uname") or ""),
        str(ev.get("uid") or ""),
        str(ev.get("gname") or ""),
        str(ev.get("gid") or ""),
        str(ev.get("mtime") or ""),
        str(ev.get("inode") or ""),
        str(ev.get("md5") or ""),
        str(ev.get("sha1") or ""),
    )


def _db():
    conn = sqlite3.connect(EVENTS_DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def _event_store_init():
    # Fail-open: kalau path DB tak bisa ditulis (mis. /scripts read-only karena
    # FLEET_EVENTS_DB belum di-set), jangan sampai mematikan fleet-monitor.
    try:
        os.makedirs(os.path.dirname(EVENTS_DB) or ".", exist_ok=True)
        with closing(_db()) as conn, conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    agent TEXT, agent_id TEXT, path TEXT, hash TEXT,
                    severity TEXT, status TEXT, ai TEXT, url TEXT, verdict TEXT,
                    rule_id TEXT, rule_level INTEGER, rule_desc TEXT,
                    source TEXT NOT NULL DEFAULT 'soar',
                    size TEXT, perm TEXT, uname TEXT, uid TEXT,
                    gname TEXT, gid TEXT, mtime TEXT, inode TEXT,
                    md5 TEXT, sha1 TEXT
                )"""
            )
            for col in ("size", "perm", "uname", "uid", "gname", "gid", "mtime", "inode", "md5", "sha1"):
                try:
                    conn.execute(f"ALTER TABLE events ADD COLUMN {col} TEXT")
                except Exception:
                    pass
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id, ts)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity, ts)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source, ts)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_source_sev ON events(source, severity)"
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS indexer_sync_pending (
                    event_id TEXT PRIMARY KEY,
                    enqueued_at TEXT NOT NULL
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    prefix TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_used_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0
                )"""
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)"
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    email TEXT,
                    name TEXT,
                    created_at TEXT NOT NULL,
                    last_login_at TEXT,
                    active INTEGER NOT NULL DEFAULT 1,
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    totp_secret_enc TEXT,
                    totp_pending_secret_enc TEXT,
                    totp_recovery_hashes TEXT,
                    totp_last_step INTEGER,
                    totp_enabled_at TEXT,
                    token_version INTEGER NOT NULL DEFAULT 1
                )"""
            )
            for col, col_def in (
                ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("totp_secret_enc", "TEXT"),
                ("totp_pending_secret_enc", "TEXT"),
                ("totp_recovery_hashes", "TEXT"),
                ("totp_last_step", "INTEGER"),
                ("totp_enabled_at", "TEXT"),
                ("token_version", "INTEGER NOT NULL DEFAULT 1"),
            ):
                try:
                    conn.execute(f"ALTER TABLE users ADD COLUMN {col} {col_def}")
                except Exception:
                    pass
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)"
            )
            try:
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique "
                    "ON users(LOWER(email)) WHERE email IS NOT NULL AND TRIM(email) != ''"
                )
            except Exception:
                pass
            _init_default_users(conn)
            conn.execute(
                """CREATE TABLE IF NOT EXISTS agent_enrollment_requests (
                    id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    os TEXT NOT NULL,
                    arch TEXT,
                    ip TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    agent_id TEXT,
                    poll_token TEXT,
                    claim_secret_hash TEXT,
                    token_claimed_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT,
                    approved_by TEXT
                )"""
            )
            for col in ("claim_secret_hash", "token_claimed_at"):
                try:
                    conn.execute(f"ALTER TABLE agent_enrollment_requests ADD COLUMN {col} TEXT")
                except Exception:
                    pass
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_enroll_status ON agent_enrollment_requests(status)"
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS enrolled_agents (
                    agent_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    name TEXT NOT NULL,
                    poll_token TEXT NOT NULL UNIQUE,
                    os TEXT,
                    ip TEXT,
                    enrolled_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active'
                )"""
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_enrolled_poll_token ON enrolled_agents(poll_token)"
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS revoked_agents (
                    agent_id TEXT PRIMARY KEY,
                    revoked_at TEXT NOT NULL,
                    revoked_by TEXT,
                    reason TEXT
                )"""
            )
            _load_enrolled_agents(conn)
            conn.execute(
                """CREATE TABLE IF NOT EXISTS system_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    updated_by TEXT
                )"""
            )
            _init_default_settings(conn)
            conn.execute(
                """CREATE TABLE IF NOT EXISTS agent_investigations (
                    id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    title TEXT NOT NULL,
                    agent_source TEXT NOT NULL,
                    model TEXT,
                    verdict TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    analysis TEXT NOT NULL,
                    recommendations TEXT,
                    mitre_techniques TEXT,
                    target_agent_ids TEXT,
                    target_hashes TEXT,
                    target_paths TEXT,
                    created_by TEXT
                )"""
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_inv_ts ON agent_investigations(ts)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_inv_verdict ON agent_investigations(verdict, ts)"
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS scan_results (
                    agent_id TEXT PRIMARY KEY,
                    agent_name TEXT,
                    path TEXT,
                    trigger TEXT,
                    started TEXT,
                    finished TEXT,
                    elapsed_ms INTEGER DEFAULT 0,
                    scanned INTEGER DEFAULT 0,
                    new_hashes INTEGER DEFAULT 0,
                    known_hashes INTEGER DEFAULT 0,
                    malicious_hashes INTEGER DEFAULT 0,
                    risky_files INTEGER DEFAULT 0,
                    misp_hits INTEGER DEFAULT 0,
                    mb_hits INTEGER DEFAULT 0,
                    total_bytes INTEGER DEFAULT 0,
                    truncated INTEGER DEFAULT 0,
                    analysis_status TEXT DEFAULT 'idle',
                    ai_triage_json TEXT,
                    files_json TEXT,
                    scan_gen INTEGER DEFAULT 0
                )"""
            )
            try:
                conn.execute("ALTER TABLE scan_results ADD COLUMN scan_gen INTEGER DEFAULT 0")
            except Exception:
                pass
            conn.execute(
                """CREATE TABLE IF NOT EXISTS known_hashes (
                    sha256 TEXT PRIMARY KEY,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL
                )"""
            )
            _fleet_soc.init_soc_tables(conn)
            _scan_store_load(conn)
        print(f"event store siap: {EVENTS_DB}", flush=True)
        _event_store_load_recent()
        _command_store_load_queued()
    except Exception as e:
        print(f"event store init gagal (riwayat nonaktif): {e}", flush=True)


def _command_store_load_queued():
    """Muat antrean command berstatus 'queued' dari SQLite ke memory buffer COMMANDS."""
    loaded = _fleet_soc.load_queued_commands(_db)
    with _fleet_locks.COMMANDS_LOCK:
        for aid, items in loaded.items():
            COMMANDS[aid] = items[-COMMANDS_MAX:]


def _scan_row_to_dict(r):
    try:
        files = json.loads(r["files_json"]) if r["files_json"] else []
    except Exception:
        files = []
    try:
        ai_triage = json.loads(r["ai_triage_json"]) if r["ai_triage_json"] else None
    except Exception:
        ai_triage = None
    keys = r.keys() if hasattr(r, "keys") else ()
    scan_gen = int(r["scan_gen"] or 0) if "scan_gen" in keys else 0
    return {
        "agent_id": r["agent_id"],
        "agent_name": r["agent_name"] or "",
        "path": r["path"] or "",
        "trigger": r["trigger"] or "on-demand",
        "started": r["started"] or "",
        "finished": r["finished"] or "",
        "elapsed_ms": int(r["elapsed_ms"] or 0),
        "scanned": int(r["scanned"] or 0),
        "new_hashes": int(r["new_hashes"] or 0),
        "known_hashes": int(r["known_hashes"] or 0),
        "malicious_hashes": int(r["malicious_hashes"] or 0),
        "risky_files": int(r["risky_files"] or 0),
        "misp_hits": int(r["misp_hits"] or 0),
        "mb_hits": int(r["mb_hits"] or 0),
        "total_bytes": int(r["total_bytes"] or 0),
        "truncated": bool(r["truncated"]),
        "analysis_status": r["analysis_status"] or "idle",
        "ai_triage": ai_triage,
        "files": files if isinstance(files, list) else [],
        "scan_gen": scan_gen,
    }


def _scan_store_load(conn):
    """Muat KNOWN_HASHES dan seluruh SCAN_RESULTS terakhir dari SQLite saat startup."""
    try:
        cur_kh = conn.execute(
            "SELECT sha256, last_seen FROM known_hashes ORDER BY last_seen DESC LIMIT ?",
            (KNOWN_HASHES_MAX,),
        )
        with _fleet_locks.SCAN_LOCK:
            for r in cur_kh.fetchall():
                KNOWN_HASHES[str(r["sha256"])] = float(r["last_seen"])
            cur_sr = conn.execute("SELECT * FROM scan_results ORDER BY finished DESC")
            loaded_scans = []
            for r in cur_sr.fetchall():
                scan_obj = _scan_row_to_dict(r)
                if scan_obj["analysis_status"] == "running":
                    scan_obj["analysis_status"] = "error"
                aid = scan_obj["agent_id"]
                SCAN_RESULTS[aid] = scan_obj
                _SCAN_GENERATIONS[aid] = max(
                    int(_SCAN_GENERATIONS.get(aid, 0) or 0),
                    int(scan_obj.get("scan_gen") or 0),
                )
                if len(loaded_scans) < SCAN_HISTORY_MAX:
                    loaded_scans.append({k: v for k, v in scan_obj.items() if k != "files"})
            if loaded_scans:
                SCAN_HISTORY[:] = list(reversed(loaded_scans))[-SCAN_HISTORY_MAX:]
    except Exception as e:
        print(f"scan_store_load error: {e}", flush=True)


def _scan_store_get(agent_id):
    """Ambil hasil scan terakhir 1 agent dari SQLite jika belum ada di memori."""
    try:
        with closing(_db()) as conn:
            row = conn.execute(
                "SELECT * FROM scan_results WHERE agent_id = ?",
                (str(agent_id),),
            ).fetchone()
        if not row:
            return None
        return _scan_row_to_dict(row)
    except Exception as e:
        print(f"scan_store_get error: {e}", flush=True)
        return None


def _scan_store_save(scan_obj, seen_hashes=None, now_ts=None):
    """Simpan hasil scan on-demand dan hash dikenal secara persisten ke SQLite."""
    try:
        ts_val = float(now_ts if now_ts is not None else time.time())
        scan_gen = int(scan_obj.get("scan_gen") or 0)
        with closing(_db()) as conn, conn:
            conn.execute(
                """INSERT INTO scan_results (
                    agent_id, agent_name, path, trigger, started, finished,
                    elapsed_ms, scanned, new_hashes, known_hashes, malicious_hashes,
                    risky_files, misp_hits, mb_hits, total_bytes, truncated,
                    analysis_status, ai_triage_json, files_json, scan_gen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    agent_name=excluded.agent_name,
                    path=excluded.path,
                    trigger=excluded.trigger,
                    started=excluded.started,
                    finished=excluded.finished,
                    elapsed_ms=excluded.elapsed_ms,
                    scanned=excluded.scanned,
                    new_hashes=excluded.new_hashes,
                    known_hashes=excluded.known_hashes,
                    malicious_hashes=excluded.malicious_hashes,
                    risky_files=excluded.risky_files,
                    misp_hits=excluded.misp_hits,
                    mb_hits=excluded.mb_hits,
                    total_bytes=excluded.total_bytes,
                    truncated=excluded.truncated,
                    analysis_status=excluded.analysis_status,
                    ai_triage_json=excluded.ai_triage_json,
                    files_json=excluded.files_json,
                    scan_gen=excluded.scan_gen
                WHERE excluded.scan_gen >= COALESCE(scan_results.scan_gen, 0)""",
                (
                    scan_obj["agent_id"],
                    scan_obj.get("agent_name", ""),
                    scan_obj.get("path", ""),
                    scan_obj.get("trigger", "on-demand"),
                    scan_obj.get("started", ""),
                    scan_obj.get("finished", ""),
                    int(scan_obj.get("elapsed_ms", 0) or 0),
                    int(scan_obj.get("scanned", 0) or 0),
                    int(scan_obj.get("new_hashes", 0) or 0),
                    int(scan_obj.get("known_hashes", 0) or 0),
                    int(scan_obj.get("malicious_hashes", 0) or 0),
                    int(scan_obj.get("risky_files", 0) or 0),
                    int(scan_obj.get("misp_hits", 0) or 0),
                    int(scan_obj.get("mb_hits", 0) or 0),
                    int(scan_obj.get("total_bytes", 0) or 0),
                    1 if scan_obj.get("truncated") else 0,
                    scan_obj.get("analysis_status", "idle"),
                    json.dumps(scan_obj.get("ai_triage")) if scan_obj.get("ai_triage") is not None else None,
                    json.dumps(scan_obj.get("files") or []),
                    scan_gen,
                ),
            )
            if seen_hashes:
                conn.executemany(
                    """INSERT INTO known_hashes (sha256, first_seen, last_seen)
                    VALUES (?, ?, ?)
                    ON CONFLICT(sha256) DO UPDATE SET last_seen=excluded.last_seen""",
                    [(h, ts_val, ts_val) for h in seen_hashes],
                )
    except Exception as e:
        print(f"scan_store_save error: {e}", flush=True)


def _run_scan_enrichment_and_ai(aid, run_active_intel=True, run_ai=True, expected_gen=None):
    """Perkaya hasil scan dengan MISP/MB/VT dan triase otomatis AI Reasoning Engine."""
    with _fleet_locks.SCAN_LOCK:
        curr = SCAN_RESULTS.get(aid)
        if not curr:
            return None
        curr_gen = int(curr.get("scan_gen") or 0)
        if expected_gen is not None and curr_gen != int(expected_gen):
            return None
        files = [dict(f) for f in (curr.get("files") or [])]
        scan_meta = {k: v for k, v in curr.items() if k != "files"}
        curr["analysis_status"] = "running"

    malicious_hashes = int(scan_meta.get("malicious_hashes", 0) or 0)
    risky_files = int(scan_meta.get("risky_files", 0) or 0)
    misp_hits = int(scan_meta.get("misp_hits", 0) or 0)
    mb_hits = int(scan_meta.get("mb_hits", 0) or 0)
    ai_triage = scan_meta.get("ai_triage")
    analysis_status = "done"

    try:
        ti_cfg = _get_system_setting("threat_intel_config", DEFAULT_THREAT_INTEL_CONFIG)
        sources = ti_cfg.get("sources") if isinstance(ti_cfg, dict) else {}
        if not isinstance(sources, dict):
            sources = {}
        vt_cfg = sources.get("virustotal") or {}
        mb_cfg = sources.get("malwarebazaar") or {}
        misp_cfg = sources.get("misp") or {}

        vt_key = str(vt_cfg.get("api_key") or os.environ.get("VIRUSTOTAL_API_KEY") or "").strip()
        mb_key = str(mb_cfg.get("api_key") or os.environ.get("MALWAREBAZAAR_API_KEY") or "").strip()
        misp_health = os.environ.get("MISP_HEALTH_URL", "http://127.0.0.1:8090/healthz")
        misp_lookup_url = os.environ.get(
            "MISP_LOOKUP_URL",
            misp_health[:-8] + "/lookup" if misp_health.endswith("/healthz") else "http://127.0.0.1:8090/lookup",
        )
        misp_up = bool(misp_cfg.get("enabled", True)) and check_http(misp_health, timeout=1)

        misp_cache = {}
        mb_cache = {}
        vt_fetched = {}
        vt_calls = 0
        mb_calls = 0

        for f in files:
            meta = _fleet_scan.classify_file_risk(f.get("path", ""))
            f["ext"] = meta["ext"]
            f["risky_ext"] = meta["risky_ext"]
            f["double_ext"] = meta["double_ext"]
            f["quarantined"] = meta["quarantined"]

            h = str(f.get("sha256", "")).strip().lower()
            if not h:
                continue

            # 1. VT_CACHE lokal (abaikan entri yang sudah kedaluwarsa TTL)
            now_vt = time.time()
            with _fleet_locks.VT_CACHE_LOCK:
                vt_ent = VT_CACHE.get(h)
                if isinstance(vt_ent, dict):
                    if now_vt - float(vt_ent.get("stored_at", 0) or 0) >= float(vt_ent.get("ttl", 0) or 0):
                        VT_CACHE.pop(h, None)
                        vt_ent = None
            if isinstance(vt_ent, dict):
                vt_mal = int(vt_ent.get("malicious", 0) or 0)
                vt_stats = vt_ent.get("stats") or {}
                vt_total = sum(int(v or 0) for v in vt_stats.values()) if isinstance(vt_stats, dict) else 0
                f["vt_malicious"] = vt_mal
                f["vt_total"] = vt_total
                f["vt_status"] = "malicious" if vt_mal >= 1 else ("clean" if vt_ent.get("known") else "unknown")

            # 2. MISP lokal untuk file berisiko atau baru (max 250 hash unik agar tetap cepat)
            if misp_up and not meta["quarantined"] and (meta["risky_ext"] or meta["double_ext"] or f.get("new")):
                if h not in misp_cache and len(misp_cache) < 250:
                    misp_cache[h] = _fleet_scan.lookup_misp_hash(h, misp_lookup_url)
                misp_res = misp_cache.get(h) or {}
                if misp_res.get("hit"):
                    f["misp_hit"] = True
                    f["misp_info"] = misp_res.get("event_info", "MISP IOC")

            # 3. Active lookup MB/VT khusus file berisiko/double-extension yang belum dikenal VT_CACHE
            if run_active_intel and not meta["quarantined"] and (meta["risky_ext"] or meta["double_ext"]):
                if mb_cfg.get("enabled", True) and mb_key and h not in mb_cache and mb_calls < 10:
                    mb_cache[h] = _fleet_scan.lookup_malwarebazaar_hash(h, mb_key)
                    mb_calls += 1
                mb_res = mb_cache.get(h) or {}
                if mb_res.get("hit"):
                    f["mb_hit"] = True
                    f["mb_signature"] = mb_res.get("signature", "MalwareBazaar")

                if (
                    vt_cfg.get("enabled", True)
                    and vt_key
                    and not isinstance(vt_ent, dict)
                    and h not in vt_fetched
                    and vt_calls < 4
                ):
                    vt_res = _fleet_scan.lookup_virustotal_hash(h, vt_key)
                    vt_calls += 1
                    if vt_res.get("ok"):
                        vt_fetched[h] = vt_res
                        now_ts = time.time()
                        vt_mal = int(vt_res.get("malicious", 0) or 0)
                        known = bool(vt_res.get("found"))
                        ent = {
                            "stats": {"malicious": vt_mal, "undetected": max(0, int(vt_res.get("total", 0)) - vt_mal)} if known else None,
                            "known": known,
                            "malicious": vt_mal,
                            "threat_label": "",
                            "threat_categories": [],
                            "stored_at": now_ts,
                            "ttl": _vt_ttl_secs(vt_mal, known),
                        }
                        with _fleet_locks.VT_CACHE_LOCK:
                            VT_CACHE[h] = ent
                            VT_CACHE_STATS["stores"] += 1
                        _vt_cache_save()
                if h in vt_fetched:
                    vr = vt_fetched[h]
                    f["vt_malicious"] = int(vr.get("malicious", 0) or 0)
                    f["vt_total"] = int(vr.get("total", 0) or 0)
                    f["vt_status"] = str(vr.get("status", "unknown"))

            f["threat_level"] = _fleet_scan.compute_threat_level(f)
            f["malicious"] = f["threat_level"] == "malicious"

        files.sort(key=_fleet_scan.file_sort_key)
        malicious_hashes = sum(1 for f in files if f.get("malicious"))
        risky_files = sum(1 for f in files if f.get("risky_ext") or f.get("double_ext"))
        misp_hits = sum(1 for f in files if f.get("misp_hit"))
        mb_hits = sum(1 for f in files if f.get("mb_hit"))

        default_verdict = "THREAT" if malicious_hashes > 0 else ("REVIEW" if risky_files > 0 else "CLEAN")
        default_risk = "HIGH" if malicious_hashes > 0 else ("MEDIUM" if risky_files > 0 else "LOW")

        if run_ai:
            ai_cfg = _merge_ai_defaults(_get_system_setting("ai_config", DEFAULT_AI_CONFIG))
            if not ai_cfg.get("enabled", True):
                analysis_status = "skipped"
                ai_triage = {
                    "verdict": "SKIPPED",
                    "risk_level": default_risk,
                    "summary": "AI Reasoning Engine nonaktif di Settings. Klasifikasi ekstensi dan Threat Intel lokal tetap berjalan.",
                    "highlights": [],
                    "recommendations": [],
                    "generated_at": datetime.now(WITA).isoformat(),
                }
            else:
                top_candidates = [
                    {
                        "path": f.get("path"),
                        "size": f.get("size"),
                        "sha256": f.get("sha256"),
                        "ext": f.get("ext", ""),
                        "double_ext": bool(f.get("double_ext")),
                        "new": bool(f.get("new")),
                        "threat_level": f.get("threat_level"),
                        "vt_malicious": int(f.get("vt_malicious", 0) or 0),
                        "misp_hit": bool(f.get("misp_hit")),
                        "mb_signature": f.get("mb_signature", ""),
                    }
                    for f in files[:25]
                ]
                prompt_payload = {
                    "agent_id": aid,
                    "agent_name": scan_meta.get("agent_name", ""),
                    "scan_path": scan_meta.get("path", ""),
                    "total_scanned": len(files),
                    "new_hashes": sum(1 for f in files if f.get("new")),
                    "malicious_intel_hits": malicious_hashes,
                    "risky_or_executable_files": risky_files,
                    "misp_hits": misp_hits,
                    "mb_hits": mb_hits,
                    "truncated_at_limit": bool(scan_meta.get("truncated")),
                    "prioritized_files_sample": top_candidates,
                }
                prompt = (
                    "Analisis hasil On-demand File Scan endpoint SOAR berikut dan kembalikan HANYA JSON valid dengan schema:\n"
                    '{"verdict":"CLEAN|REVIEW|THREAT","risk_level":"LOW|MEDIUM|HIGH|CRITICAL",'
                    '"summary":"ringkasan singkat 2-3 kalimat Bahasa Indonesia tanpa emoji atau em-dash",'
                    '"highlights":["maks 4 poin temuan spesifik"],'
                    '"recommendations":["maks 4 langkah mitigasi konkret untuk analis SOC"]}\n\n'
                    f"DATA_SCAN:\n{json.dumps(prompt_payload, ensure_ascii=False)}"
                )
                prov = str(ai_cfg.get("provider") or "google").strip().lower()
                model_name = str(ai_cfg.get("model") or "").strip()
                fb_cfg = {
                    "enabled": bool(ai_cfg.get("fallback_enabled", True)),
                    "provider": ai_cfg.get("fallback_provider"),
                    "model": ai_cfg.get("fallback_model"),
                    "base_url": ai_cfg.get("fallback_base_url"),
                    "saved_key_id": ai_cfg.get("fallback_saved_key_id"),
                }
                try:
                    tok_limit = max(450, min(1200, int(ai_cfg.get("max_tokens") or 600)))
                except (TypeError, ValueError):
                    tok_limit = 600
                ai_res = _test_ai_inference(
                    prov,
                    model_name,
                    prompt=prompt,
                    base_url=ai_cfg.get("custom_base_url"),
                    fallback_config=fb_cfg,
                    temperature=ai_cfg.get("temperature", 0.3),
                    max_tokens=tok_limit,
                    system_instruction=ai_cfg.get("system_instruction")
                    or "Kamu adalah analis SOC senior. Jawab hanya dalam format JSON valid berbahasa Indonesia yang ringkas dan akurat.",
                    target="auto",
                    saved_key_id=ai_cfg.get("primary_saved_key_id"),
                )
                if ai_res.get("success"):
                    parsed = _fleet_scan.parse_ai_triage_json(ai_res.get("response", ""))
                    raw_verdict = str(parsed.get("verdict") or "").strip().upper()
                    verdict = raw_verdict if raw_verdict in ("CLEAN", "REVIEW", "THREAT") else default_verdict
                    raw_risk = str(parsed.get("risk_level") or "").strip().upper()
                    risk_lvl = raw_risk if raw_risk in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else default_risk
                    ai_triage = {
                        "verdict": verdict,
                        "risk_level": risk_lvl,
                        "summary": str(parsed.get("summary") or "").strip()[:800],
                        "highlights": [str(x).strip()[:200] for x in (parsed.get("highlights") or []) if str(x).strip()][:5],
                        "recommendations": [str(x).strip()[:200] for x in (parsed.get("recommendations") or []) if str(x).strip()][:5],
                        "provider": ai_res.get("provider", prov),
                        "model": ai_res.get("model", model_name),
                        "latency_ms": ai_res.get("latency_ms", 0),
                        "used_fallback": bool(ai_res.get("used_fallback", False)),
                        "generated_at": datetime.now(WITA).isoformat(),
                    }
                    analysis_status = "done"
                else:
                    analysis_status = "error"
                    ai_triage = {
                        "verdict": default_verdict,
                        "risk_level": default_risk,
                        "summary": f"Triase AI belum tersedia ({ai_res.get('error', 'error')}). Ringkasan berbasis aturan & Threat Intel tetap diperbarui.",
                        "highlights": [],
                        "recommendations": [],
                        "error": str(ai_res.get("error") or ""),
                        "generated_at": datetime.now(WITA).isoformat(),
                    }
    except Exception as exc:
        analysis_status = "error"
        ai_triage = {
            "verdict": "THREAT" if malicious_hashes > 0 else ("REVIEW" if risky_files > 0 else "CLEAN"),
            "risk_level": "HIGH" if malicious_hashes > 0 else ("MEDIUM" if risky_files > 0 else "LOW"),
            "summary": f"Analisis scan gagal diselesaikan ({type(exc).__name__}: {str(exc)[:180]}).",
            "highlights": [],
            "recommendations": [],
            "error": str(exc)[:300],
            "generated_at": datetime.now(WITA).isoformat(),
        }

    with _fleet_locks.SCAN_LOCK:
        latest = SCAN_RESULTS.get(aid)
        if latest and int(latest.get("scan_gen") or 0) != curr_gen:
            return None
        target = latest or dict(scan_meta)
        target.update(
            {
                "malicious_hashes": malicious_hashes,
                "risky_files": risky_files,
                "misp_hits": misp_hits,
                "mb_hits": mb_hits,
                "analysis_status": analysis_status,
                "ai_triage": ai_triage,
                "files": files,
                "scan_gen": curr_gen,
            }
        )
        SCAN_RESULTS[aid] = target
        summary_item = {k: v for k, v in target.items() if k != "files"}
        replaced = False
        for idx in range(len(SCAN_HISTORY) - 1, -1, -1):
            if SCAN_HISTORY[idx].get("agent_id") == aid and SCAN_HISTORY[idx].get("finished") == target.get("finished"):
                SCAN_HISTORY[idx] = summary_item
                replaced = True
                break
        if not replaced:
            SCAN_HISTORY.append(summary_item)
            del SCAN_HISTORY[:-SCAN_HISTORY_MAX]
        snapshot = dict(target)

    _scan_store_save(snapshot)
    return snapshot


def _trigger_scan_analysis_async(aid, expected_gen=None):
    t = threading.Thread(
        target=_run_scan_enrichment_and_ai,
        args=(aid, True, True, expected_gen),
        daemon=True,
    )
    t.start()


def _record_audit(action, target="", status="ok", detail="", actor="system", role="", ip=""):
    return _fleet_soc.append_audit_log(
        _db,
        action=action,
        target=target,
        status=status,
        detail=detail,
        actor=actor,
        role=role,
        ip=ip,
    )


def _event_store_load_recent():
    """Muat event terbaru dari SQLite ke memory buffer EVENTS saat startup."""
    global EVENTS
    try:
        with closing(_db()) as conn:
            cur = conn.execute(
                "SELECT * FROM events WHERE source = 'soar' ORDER BY ts DESC LIMIT ?",
                (EVENTS_MAX,),
            )
            rows = [dict(r) for r in cur.fetchall()]
            if rows:
                EVENTS = list(reversed(rows))
                print(f"event store: {len(EVENTS)} event dimuat ke ring buffer", flush=True)
    except Exception as e:
        print(f"event store load recent error: {e}", flush=True)


def _event_store_insert(ev):
    """Simpan event ke riwayat durable. Gagal DB tidak boleh mematikan ingest."""
    global _events_insert_count
    try:
        with closing(_db()) as conn, conn:
            conn.execute(
                """INSERT OR IGNORE INTO events
                (id, ts, agent, agent_id, path, hash, severity, status, ai, url,
                 verdict, rule_id, rule_level, rule_desc, source,
                 size, perm, uname, uid, gname, gid, mtime, inode, md5, sha1)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                _event_row(ev),
            )
        _events_insert_count += 1
        _EVENT_STATS_CACHE["ts"] = 0  # Invalidate agar /api/fleet langsung hitung ulang
        if _events_insert_count % EVENTS_PRUNE_EVERY == 0:
            _event_store_prune()
        if _soar_indexer_sync_enabled():
            _enqueue_indexer_push(dict(ev))
    except Exception as e:
        print(f"event store insert error: {e}", flush=True)


def _event_store_prune(now=None):
    """Buang event lebih tua dari retensi, lalu cap jumlah baris (terbaru menang)."""
    cutoff = _to_utc_iso(
        (now or datetime.now(WITA)) - timedelta(days=EVENTS_RETENTION_DAYS)
    )
    try:
        with closing(_db()) as conn, conn:
            conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            conn.execute(
                "DELETE FROM events WHERE id IN ("
                "SELECT id FROM events ORDER BY ts DESC LIMIT -1 OFFSET ?)",
                (EVENTS_MAX_ROWS,),
            )
    except Exception as e:
        print(f"event store prune error: {e}", flush=True)


def _event_store_query(since=None, until=None, severity=None, agent_id=None, q=None, limit=HISTORY_MAX_LIMIT):
    """Ambil event SOAR dalam rentang dengan batas atas aman."""
    where = ["source = 'soar'"]
    params = []
    if since:
        where.append("ts >= ?")
        params.append(_to_utc_iso(since))
    if until:
        where.append("ts <= ?")
        params.append(_to_utc_iso(until))
    if agent_id:
        where.append("agent_id = ?")
        params.append(str(agent_id))
    if severity:
        where.append("severity IN (%s)" % ",".join("?" * len(severity)))
        params.extend(severity)
    for token in q or []:
        like = f"%{token}%"
        where.append(
            "(path LIKE ? OR hash LIKE ? OR url LIKE ? OR agent LIKE ?"
            " OR ai LIKE ? OR rule_desc LIKE ?)"
        )
        params.extend([like] * 6)
    safe_limit = max(1, min(int(limit or HISTORY_MAX_LIMIT), HISTORY_MAX_LIMIT))
    sql = "SELECT * FROM events WHERE " + " AND ".join(where) + " ORDER BY ts DESC LIMIT ?"
    params.append(safe_limit)
    try:
        with closing(_db()) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"event store query error: {e}", flush=True)
        return []


def _hash_api_key(token):
    return _fleet_api_keys.hash_api_key(token)


def _api_key_create(name, scopes):
    return _fleet_api_keys.api_key_create(_db, name, scopes)


def _api_key_list(include_revoked=False):
    return _fleet_api_keys.api_key_list(_db, include_revoked=include_revoked)


def _api_key_revoke(key_id):
    return _fleet_api_keys.api_key_revoke(_db, key_id)


def _api_key_rotate(key_id):
    return _fleet_api_keys.api_key_rotate(_db, key_id)


def _verify_api_key(headers, required_scope=""):
    return _fleet_api_keys.verify_api_key(_db, _API_KEY_LAST_TOUCH, headers, required_scope=required_scope)


INVESTIGATION_MAX_ROWS = _fleet_api_keys.INVESTIGATION_MAX_ROWS


def _clean_str_list(val, max_items=25):
    return _fleet_api_keys.clean_str_list(val, max_items=max_items)


def _investigation_row_to_dict(row):
    return _fleet_api_keys.investigation_row_to_dict(row)


def _investigation_create(data, created_by="external-agent"):
    return _fleet_api_keys.investigation_create(_db, data, created_by=created_by)


def _investigation_list(limit=50, verdict=None, severity=None, q=None, agent_source=None):
    return _fleet_api_keys.investigation_list(
        _db, limit=limit, verdict=verdict, severity=severity, q=q, agent_source=agent_source
    )


def _investigation_delete(inv_id):
    return _fleet_api_keys.investigation_delete(_db, inv_id)


def _hash_password(password, salt=None):
    return _fleet_sec.hash_password(password, salt=salt)


def _verify_password(password, stored_hash):
    return _fleet_sec.verify_password(password, stored_hash)


def _init_default_users(conn):
    return _fleet_users.init_default_users(conn, EVENTS_DB, hash_password_fn=_hash_password)


def _user_public_dict(row):
    return _fleet_users.user_public_dict(row)


def _user_by_email(email):
    return _user_by_identity(email=email)


def _user_by_identity(email="", username=""):
    return _fleet_users.user_by_identity(_db, email=email, username=username)


def _user_list():
    return _fleet_users.user_list(_db)


def _user_setup_status():
    return _fleet_users.user_setup_status(_db)


def _user_setup_create_first_admin(username, password, email="", name=""):
    return _fleet_users.user_setup_create_first_admin(
        _db, username, password, email=email, name=name, hash_password_fn=_hash_password
    )


def _user_create(username, password, role="viewer", email="", name=""):
    return _fleet_users.user_create(
        _db, username, password, role=role, email=email, name=name, hash_password_fn=_hash_password
    )


def _user_update(user_id, updates):
    return _fleet_users.user_update(_db, user_id, updates, hash_password_fn=_hash_password)


def _user_delete(user_id):
    return _fleet_users.user_delete(_db, user_id)


def _user_authenticate(username, password):
    return _fleet_users.user_authenticate(_db, username, password, verify_password_fn=_verify_password)


def _user_touch_login(username="", email=""):
    return _fleet_users.user_touch_login(_db, username=username, email=email)


def _user_find_by_identity(conn, username="", email="", user_id=""):
    return _fleet_users.user_find_by_identity(conn, username=username, email=email, user_id=user_id)


def _parse_recovery_hashes(raw):
    return _fleet_users.parse_recovery_hashes(raw)


def _user_mfa_status(username="", email=""):
    return _fleet_users.user_mfa_status(_db, username=username, email=email)


def _user_mfa_setup_start(username="", email="", issuer=_fleet_totp.DEFAULT_ISSUER):
    return _fleet_users.user_mfa_setup_start(_db, username=username, email=email, issuer=issuer)


def _user_mfa_setup_confirm(username="", email="", code="", now=None):
    return _fleet_users.user_mfa_setup_confirm(_db, username=username, email=email, code=code, now=now)


def _verify_user_mfa_row(conn, row, code, now=None):
    return _fleet_users.verify_user_mfa_row(conn, row, code, now=now)


def _user_mfa_verify(username="", email="", code="", complete_login=False, now=None):
    return _fleet_users.user_mfa_verify(_db, username=username, email=email, code=code, complete_login=complete_login, now=now)


def _user_mfa_disable(username="", email="", user_id="", code="", admin_override=False, now=None):
    return _fleet_users.user_mfa_disable(
        _db, username=username, email=email, user_id=user_id, code=code, admin_override=admin_override, now=now
    )


def _user_mfa_regenerate_recovery(username="", email="", code="", now=None):
    return _fleet_users.user_mfa_regenerate_recovery(_db, username=username, email=email, code=code, now=now)


_CF_SYNC_STATE = _fleet_users.CF_SYNC_STATE


def _cf_access_config():
    return _fleet_users.cf_access_config()


def _cf_active_user_emails():
    return _fleet_users.cf_active_user_emails(_db)


def _cf_build_include_rules(existing_include, emails):
    return _fleet_users.cf_build_include_rules(existing_include, emails)


def _cf_api_request(url, token, method="GET", payload=None, timeout=12):
    return _fleet_users.cf_api_request(url, token, method=method, payload=payload, timeout=timeout)


def _cf_sync_status_summary():
    return _fleet_users.cf_sync_status_summary(_db)


def _sync_cloudflare_access_policy():
    return _fleet_users.sync_cloudflare_access_policy(_db, cf_api_request_fn=_cf_api_request)


def _load_enrolled_agents(conn):
    return _fleet_enroll.load_enrolled_agents(
        conn, FLEET_AGENT_POLL_TOKENS, _valid_agent_id, MIN_RUNTIME_SECRET_LENGTH
    )


def _enroll_request_create(hostname, os_name="linux", arch="x86_64", ip="", max_pending=None):
    return _fleet_enroll.enroll_request_create(
        _db, _hash_api_key, hostname, os_name=os_name, arch=arch, ip=ip, max_pending=max_pending
    )


def _enroll_request_get(req_id):
    return _fleet_enroll.enroll_request_get(_db, req_id)


def _enroll_claim_status(req_id, claim_secret=""):
    return _fleet_enroll.enroll_claim_status(_db, _hash_api_key, _ts_epoch, req_id, claim_secret=claim_secret)


def _enroll_requests_list(status_filter=None):
    return _fleet_enroll.enroll_requests_list(_db, status_filter=status_filter)


def _next_agent_id(conn):
    return _fleet_enroll.next_agent_id(conn, FLEET_AGENT_POLL_TOKENS)


def _enroll_request_approve(req_id, custom_agent_id=None, custom_name=None, approved_by="admin"):
    return _fleet_enroll.enroll_request_approve(
        EVENTS_DB, FLEET_AGENT_POLL_TOKENS, _valid_agent_id, req_id,
        custom_agent_id=custom_agent_id, custom_name=custom_name, approved_by=approved_by
    )


def _enroll_request_reject(req_id, rejected_by="admin"):
    return _fleet_enroll.enroll_request_reject(_db, req_id, rejected_by=rejected_by)


def _enroll_agent_revoke(agent_id, revoked_by="admin", reason="", remove_heartbeat=False):
    return _fleet_enroll.enroll_agent_revoke(
        _db, FLEET_AGENT_POLL_TOKENS, HEARTBEATS, COMMANDS, _save_state, _valid_agent_id,
        agent_id, revoked_by=revoked_by, reason=reason, remove_heartbeat=remove_heartbeat
    )


def _enroll_agent_rotate_token(agent_id, rotated_by="admin"):
    return _fleet_enroll.enroll_agent_rotate_token(
        _db, FLEET_AGENT_POLL_TOKENS, HEARTBEATS, _valid_agent_id, agent_id, rotated_by=rotated_by
    )


def _generate_linux_installer_script(server_origin):
    return _fleet_installers.generate_linux_installer_script(server_origin)


def _generate_macos_installer_script(server_origin):
    return _fleet_installers.generate_macos_installer_script(server_origin)


def _generate_windows_installer_script(server_origin):
    return _fleet_installers.generate_windows_installer_script(server_origin)


def _generate_linux_update_script(server_origin):
    return _fleet_installers.generate_linux_update_script(server_origin)


def _generate_macos_update_script(server_origin):
    return _fleet_installers.generate_macos_update_script(server_origin)


def _generate_windows_update_script(server_origin):
    return _fleet_installers.generate_windows_update_script(server_origin)

DEFAULT_AI_CONFIG = _fleet_ai.DEFAULT_AI_CONFIG
PROVIDER_ENV_KEYS = _fleet_ai.PROVIDER_ENV_KEYS


def _merge_ai_defaults(raw):
    return _fleet_ai.merge_ai_defaults(raw)


def _resolve_provider_env_key(provider):
    return _fleet_ai.resolve_provider_env_key(provider)


def _find_saved_key(saved_keys, key_id):
    return _fleet_ai.find_saved_key(saved_keys, key_id)


def _sanitize_discovered_models(raw_models):
    return _fleet_ai.sanitize_discovered_models(raw_models)


def _sanitize_saved_key_entry(item, existing_by_id):
    return _fleet_ai.sanitize_saved_key_entry(item, existing_by_id)


def _resolve_ai_key(inline_key, saved_key_id, stored_ai, slot_key_field="api_key", provider=""):
    return _fleet_ai.resolve_ai_key(inline_key, saved_key_id, stored_ai, slot_key_field=slot_key_field, provider=provider)


DEFAULT_THREAT_INTEL_CONFIG = _fleet_settings.DEFAULT_THREAT_INTEL_CONFIG


def _mask_secret(val):
    return _fleet_settings.mask_secret(val)


def _init_default_settings(conn):
    return _fleet_settings.init_default_settings(
        conn, default_ai_config=DEFAULT_AI_CONFIG, default_ti_config=DEFAULT_THREAT_INTEL_CONFIG
    )


def _transform_settings_secrets(key, value, fn):
    return _fleet_settings.transform_settings_secrets(key, value, fn)


def _get_system_setting(key, default=None):
    return _fleet_settings.get_system_setting(_db, key, default=default)


def _set_system_setting(key, value, updated_by="admin"):
    return _fleet_settings.set_system_setting(_db, key, value, updated_by=updated_by)


def _get_masked_settings():
    return _fleet_settings.get_masked_settings(
        _db, default_ai_config=DEFAULT_AI_CONFIG, default_ti_config=DEFAULT_THREAT_INTEL_CONFIG
    )


def _update_system_settings(payload, updated_by="admin"):
    return _fleet_settings.update_system_settings(
        _db,
        payload,
        updated_by=updated_by,
        default_ai_config=DEFAULT_AI_CONFIG,
        default_ti_config=DEFAULT_THREAT_INTEL_CONFIG,
    )


_OPENAI_COMPAT_BASES = _fleet_ai.OPENAI_COMPAT_BASES
_OPENAI_COMPAT_DEFAULTS = _fleet_ai.OPENAI_COMPAT_DEFAULTS
_NON_CHAT_EXPERIENTIAL_MODELS = _fleet_ai.NON_CHAT_EXPERIENTIAL_MODELS


def _format_http_error(exc, effective_key=""):
    return _fleet_ai.format_http_error(exc, effective_key=effective_key)


def _invoke_ai_provider(
    provider,
    model_name,
    prompt,
    api_key=None,
    base_url=None,
    temperature=0.3,
    max_tokens=300,
    system_instruction=None,
):
    return _fleet_ai.invoke_ai_provider(
        provider, model_name, prompt, api_key=api_key, base_url=base_url,
        temperature=temperature, max_tokens=max_tokens, system_instruction=system_instruction,
        circuit_breaker=AI_CIRCUIT_BREAKER,
    )


def _base_url_allowed_for_stored_key(stored_ai, prov, base_url, saved_key_id=None, slot_field=""):
    return _fleet_ai.base_url_allowed_for_stored_key(
        stored_ai, prov, base_url, saved_key_id=saved_key_id, slot_field=slot_field
    )


def _fetch_provider_models(provider, api_key=None, base_url=None, saved_key_id=None, slot=None):
    return _fleet_ai.fetch_provider_models(
        provider, api_key=api_key, base_url=base_url, saved_key_id=saved_key_id, slot=slot,
        get_setting_fn=_get_system_setting,
    )


def _test_ai_inference(
    provider,
    model_name,
    prompt="Tes analisis SOC",
    api_key=None,
    base_url=None,
    fallback_config=None,
    temperature=0.3,
    max_tokens=300,
    system_instruction=None,
    target="primary",
    saved_key_id=None,
):
    return _fleet_ai.test_ai_inference(
        provider, model_name, prompt=prompt, api_key=api_key, base_url=base_url,
        fallback_config=fallback_config, temperature=temperature, max_tokens=max_tokens,
        system_instruction=system_instruction, target=target, saved_key_id=saved_key_id,
        get_setting_fn=_get_system_setting, invoke_fn=_invoke_ai_provider,
        circuit_breaker=AI_CIRCUIT_BREAKER,
    )


def _wazuh_enabled():
    return _fleet_indexer.wazuh_enabled()


def _is_loopback_http(url):
    return _fleet_indexer.is_loopback_http(url)


def _indexer_auth_headers():
    return _fleet_indexer.indexer_auth_headers(INDEXER_USER, INDEXER_PASS)


def _soar_indexer_sync_enabled():
    return _fleet_indexer.soar_indexer_sync_enabled(INDEXER_URL, INDEXER_PASS)


def _indexer_enabled():
    return _fleet_indexer.indexer_enabled(INDEXER_URL, INDEXER_PASS)


def _to_indexer_time(value):
    return _fleet_indexer.to_indexer_time(value, _to_utc_iso)


_INDEXER_Q_FIELDS = _fleet_indexer.INDEXER_Q_FIELDS
_RULE_MITRE_FALLBACK = _fleet_indexer.RULE_MITRE_FALLBACK


def _indexer_severity_clause(severity):
    return _fleet_indexer.indexer_severity_clause(severity)


def _indexer_filter_clauses(since, until, agent_id=None, q=None):
    return _fleet_indexer.indexer_filter_clauses(since, until, agent_id=agent_id, q=q)


def _indexer_search_body(since, until, size, severity=None, agent_id=None, q=None):
    return _fleet_indexer.indexer_search_body(
        since, until, size, INDEXER_SEARCH_MAX, severity=severity, agent_id=agent_id, q=q
    )


def _indexer_stats_body(since, until, agent_id=None, q=None):
    return _fleet_indexer.indexer_stats_body(since, until, agent_id=agent_id, q=q)


def _indexer_post(body):
    return _fleet_indexer.indexer_post(INDEXER_URL, INDEXER_INDEX, INDEXER_USER, INDEXER_PASS, _INSECURE, body)


def _indexer_search_full(since, until, size, severity=None, agent_id=None, q=None):
    return _fleet_indexer.indexer_search_full(
        _indexer_post, INDEXER_SEARCH_MAX, since, until, size, severity=severity, agent_id=agent_id, q=q
    )


def _indexer_search(since, until, size, severity=None, agent_id=None, q=None):
    hits, ok, _ = _indexer_search_full(since, until, size, severity, agent_id, q)
    return hits, ok


def _indexer_stats(since, until, agent_id=None, q=None):
    return _fleet_indexer.indexer_stats(_indexer_post, since, until, agent_id=agent_id, q=q)


def _indexer_map(hit):
    return _fleet_indexer.indexer_map(hit, _to_utc_iso)


def _ts_epoch(value):
    return _fleet_indexer.ts_epoch(value)


def _event_to_indexer_doc(ev):
    return _fleet_indexer.event_to_indexer_doc(ev, _to_utc_iso)


_INDEXER_PUSH_QUEUE = queue.Queue(maxsize=256)
_INDEXER_WORKER_STARTED = False
_INDEXER_WORKER_LOCK = threading.Lock()


def _mark_pending_sync(event_id):
    if not event_id:
        return
    try:
        with closing(_db()) as conn, conn:
            conn.execute(
                "INSERT OR IGNORE INTO indexer_sync_pending (event_id, enqueued_at) VALUES (?, ?)",
                (str(event_id), datetime.now(timezone.utc).isoformat()),
            )
    except Exception:
        pass


def _clear_pending_sync(event_id):
    if not event_id:
        return
    try:
        with closing(_db()) as conn, conn:
            conn.execute("DELETE FROM indexer_sync_pending WHERE event_id = ?", (str(event_id),))
    except Exception:
        pass


def _replay_pending_sync(limit=50):
    try:
        with closing(_db()) as conn:
            rows = conn.execute(
                """SELECT e.* FROM events e
                   INNER JOIN indexer_sync_pending p ON p.event_id = e.id
                   ORDER BY p.enqueued_at ASC LIMIT ?""",
                (limit,),
            ).fetchall()
        for r in rows:
            ev = dict(r)
            if _indexer_push_event(ev):
                _clear_pending_sync(ev.get("id"))
            else:
                return False
        return True
    except Exception:
        return False


def _indexer_push_worker():
    backoff = 1
    while True:
        try:
            ev = _INDEXER_PUSH_QUEUE.get(timeout=30)
        except queue.Empty:
            _replay_pending_sync(limit=50)
            continue
        try:
            ok = _indexer_push_event(ev)
            if ok:
                _clear_pending_sync(ev.get("id"))
                backoff = 1
                _replay_pending_sync(limit=50)
            else:
                time.sleep(backoff)
                backoff = min(backoff * 2, 30)
        except Exception as e:
            print(f"indexer worker error: {e}", flush=True)
        finally:
            _INDEXER_PUSH_QUEUE.task_done()


def _start_indexer_worker():
    global _INDEXER_WORKER_STARTED
    with _INDEXER_WORKER_LOCK:
        if not _INDEXER_WORKER_STARTED:
            threading.Thread(target=_indexer_push_worker, daemon=True).start()
            _INDEXER_WORKER_STARTED = True


def _enqueue_indexer_push(ev):
    _mark_pending_sync(ev.get("id"))
    _start_indexer_worker()
    try:
        _INDEXER_PUSH_QUEUE.put_nowait(ev)
    except queue.Full:
        print("indexer push queue penuh, ID tetap tersimpan di indexer_sync_pending", flush=True)


def _indexer_push_event(ev):
    return _fleet_indexer.indexer_push_event(
        ev, INDEXER_URL, INDEXER_USER, INDEXER_PASS, _INSECURE, _indexer_enabled, _event_to_indexer_doc
    )


def build_mitre_hits(since=None, until=None, agent_id=None, limit=50):
    return _fleet_indexer.build_mitre_hits(
        _db, INDEXER_URL, INDEXER_USER, INDEXER_PASS, _INSECURE, _indexer_enabled, _to_utc_iso,
        _event_to_indexer_doc, since=since, until=until, agent_id=agent_id, limit=limit
    )


def _partition_wazuh_dedup(soar_rows, wazuh_rows, dedup=True):
    return _fleet_indexer.partition_wazuh_dedup(soar_rows, wazuh_rows, dedup=dedup)


def _merge_history(soar_rows, wazuh_rows, dedup=True):
    return _fleet_indexer.merge_history(soar_rows, wazuh_rows, dedup=dedup)


def _subtract_stats(base_stats, dup_stats):
    return _fleet_indexer.subtract_stats(base_stats, dup_stats)


def _merge_stats(*stats_items):
    return _fleet_indexer.merge_stats(*stats_items)


def _wita_day(value):
    return _fleet_indexer.wita_day(value)


def _history_stats(events):
    return _fleet_indexer.history_stats(events)


def _parse_csv(value):
    return _fleet_indexer.parse_csv(value)


def build_event_history(
    since=None,
    until=None,
    limit=None,
    offset=0,
    severity=None,
    agent_id=None,
    q=None,
    source="all",
    dedup=True,
    triage=None,
):
    return _fleet_indexer.build_event_history(
        _db, _event_store_query, _indexer_enabled, _indexer_stats, _indexer_search_full,
        _indexer_search, _indexer_map, _to_utc_iso, HISTORY_DEFAULT_LIMIT, HISTORY_MAX_LIMIT,
        INDEXER_SEARCH_MAX, since=since, until=until, limit=limit, offset=offset,
        severity=severity, agent_id=agent_id, q=q, source=source, dedup=dedup, triage=triage
    )


def _find_installer_binary(bin_name):
    here = os.path.dirname(__file__)
    search_paths = [
        f"/deploy/bundle/{bin_name}",
        f"/agent-rs/target/release/{bin_name}",
        os.path.join(here, "../deploy/bundle", bin_name),
        os.path.join(here, "../agent-rs/target/release", bin_name),
        os.path.join(here, bin_name),
    ]
    return next((p for p in search_paths if os.path.isfile(p)), None)


def _check_login_rate_limit(key):
    now = time.time()
    window = 900.0
    max_attempts = 10
    with _LOGIN_LOCK:
        attempts = [ts for ts in _LOGIN_ATTEMPTS.get(key, []) if now - ts < window]
        _LOGIN_ATTEMPTS[key] = attempts
        if len(attempts) >= max_attempts:
            return False
    return True


def _record_login_failure(key):
    now = time.time()
    with _LOGIN_LOCK:
        attempts = [ts for ts in _LOGIN_ATTEMPTS.get(key, []) if now - ts < 900.0]
        attempts.append(now)
        _LOGIN_ATTEMPTS[key] = attempts
        if len(_LOGIN_ATTEMPTS) > 5000:
            _LOGIN_ATTEMPTS.clear()


def _clear_login_failures(key):
    with _LOGIN_LOCK:
        _LOGIN_ATTEMPTS.pop(key, None)


def _is_agent_or_command_authorized(headers, agent_id):
    if _bearer_matches(headers, FLEET_COMMAND_TOKEN):
        return True
    if not _valid_agent_id(agent_id):
        return False
    with _fleet_locks.STATE_LOCK:
        expected = str(FLEET_AGENT_POLL_TOKENS.get(agent_id, "") or "")
    return bool(expected) and _bearer_matches(headers, expected)


class _ModuleRef:
    def __init__(self, g):
        self._g = g

    def __getattr__(self, name):
        try:
            return self._g[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


_SELF_MOD = _ModuleRef(globals())


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        try:
            self.request.settimeout(15)
        except OSError:
            pass

    def log_message(self, fmt, *args):
        print(f"{self.client_address[0]} {fmt % args}", flush=True)

    def _json(self, code, obj, headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _plain_kv(self, code, pairs):
        lines = []
        for k, v in pairs:
            safe_val = str(v if v is not None else "").replace("\r", "").replace("\n", " ")
            lines.append(f"{k}={safe_val}")
        body = ("\n".join(lines) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        self._json(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})

    def _read_json(self, max_bytes=65536, require_dict=True):
        try:
            return _fleet_sec.read_bounded_json_body(self, max_bytes=max_bytes, require_dict=require_dict), None
        except OverflowError:
            self._json(413, {"error": "payload terlalu besar"})
            return None, 413
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})
            return None, 400

    def _require_command_or_scope(self, scope):
        if _bearer_matches(self.headers, FLEET_COMMAND_TOKEN):
            return True, None
        valid_key, key_info = _verify_api_key(self.headers, scope)
        if valid_key:
            return True, key_info
        self._unauthorized()
        return False, None

    def do_GET(self):
        _fleet_routes.handle_get(self, urlparse(self.path), _SELF_MOD)

    def do_POST(self):
        _fleet_routes.handle_post(self, urlparse(self.path), _SELF_MOD)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.end_headers()


def main():
    _validate_runtime_secrets()
    cfg = _cfg()
    port = cfg["port"]
    bind = os.environ.get("FLEET_BIND", "0.0.0.0").strip() or "0.0.0.0"
    _load_state()
    _vt_cache_load()
    _event_store_init()
    _event_store_prune()
    if _soar_indexer_sync_enabled():
        _start_indexer_worker()
    server = ThreadingHTTPServer((bind, port), Handler)
    wazuh_info = cfg["wazuh_url"] if _wazuh_enabled() else "disabled (WAZUH_ENABLED=false)"
    print(
        f"fleet-monitor listen {bind}:{port} (Wazuh {wazuh_info}, n8n {cfg['n8n_url']})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
