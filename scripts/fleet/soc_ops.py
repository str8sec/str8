"""SOC Operational Completeness (v1.1 / Workstream 6) helpers for fleet-monitor.

Includes:
1. Persistent Active Response Command Queue & Execution History (`commands` SQLite table + ACK)
2. Centralized Tamper-Evident Audit Trail (`audit_logs` SQLite table with SHA-256 hash chain)
3. Alert Triage Lifecycle (`alert_triage` SQLite table + event enrichment)
4. Dashboard HITL Decision Queue integration with `alert-log` service (:8091)
"""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid

WITA = timezone(timedelta(hours=8))

COMMAND_STATUSES = ("queued", "delivered", "succeeded", "failed", "expired")
COMMAND_TTL_DEFAULT = 900
COMMAND_DELIVERED_ACK_TTL = 900
COMMAND_MAX_ROWS = 5000

AUDIT_MAX_ROWS = 10000
AUDIT_LOCK = threading.RLock()

TRIAGE_STATUSES = ("new", "investigating", "contained", "false_positive", "resolved")
TRIAGE_LOCK = threading.RLock()

_SECRET_REDACT_RE = re.compile(
    r"(soar_live_[A-Za-z0-9]+|Bearer\s+[A-Za-z0-9._\-]+|eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)",
    re.IGNORECASE,
)


def _now_wita_iso():
    return datetime.now(WITA).isoformat()


def _redact_text(val, max_len=1000):
    text = str(val or "").strip()
    if not text:
        return ""
    text = _SECRET_REDACT_RE.sub("[REDACTED]", text)
    return text[:max_len]


def init_soc_tables(conn):
    """Inisialisasi tabel SQLite untuk command queue, audit trail, dan alert triage."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS commands (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            requested_by TEXT NOT NULL DEFAULT 'dashboard',
            created_at TEXT NOT NULL,
            created_epoch REAL NOT NULL,
            delivered_at TEXT NOT NULL DEFAULT '',
            completed_at TEXT NOT NULL DEFAULT '',
            output TEXT NOT NULL DEFAULT '',
            ttl_secs INTEGER NOT NULL DEFAULT 900
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_commands_agent_status ON commands(agent_id, status, created_epoch)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_commands_created ON commands(created_epoch DESC)"
    )

    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            actor TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'ok',
            ip TEXT NOT NULL DEFAULT '',
            detail TEXT NOT NULL DEFAULT '',
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, ts DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor, ts DESC)")

    conn.execute(
        """CREATE TABLE IF NOT EXISTS alert_triage (
            event_key TEXT PRIMARY KEY,
            status TEXT NOT NULL DEFAULT 'new',
            assignee TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_triage_status ON alert_triage(status, updated_at DESC)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS agent_quarantine_manifest (
            agent_id TEXT NOT NULL,
            target TEXT NOT NULL,
            quarantined_path TEXT NOT NULL DEFAULT '',
            quarantined_at TEXT NOT NULL DEFAULT '',
            quarantined_epoch REAL NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (agent_id, target)
        )"""
    )


# ---------------------------------------------------------------------------
# 1. Persistent Command Queue & Execution History (ACK)
# ---------------------------------------------------------------------------
def expire_stale_commands_conn(conn, now_epoch=None, now_iso=None):
    now_epoch = time.time() if now_epoch is None else float(now_epoch)
    now_iso = now_iso or _now_wita_iso()
    conn.execute(
        """UPDATE commands
           SET status = 'expired',
               completed_at = ?,
               output = CASE WHEN output = '' THEN 'Command TTL expired before agent poll' ELSE output END
           WHERE status = 'queued' AND (created_epoch + ttl_secs) < ?""",
        (now_iso, now_epoch),
    )
    conn.execute(
        """UPDATE commands
           SET status = 'expired',
               completed_at = ?,
               output = CASE WHEN output = '' THEN 'Command execution timeout: agent did not send ACK' ELSE output END
           WHERE status = 'delivered' AND (created_epoch + MAX(ttl_secs, ?)) < ?""",
        (now_iso, COMMAND_DELIVERED_ACK_TTL, now_epoch),
    )


def load_queued_commands(db_fn, now_epoch=None, now_iso=None):
    """Muat antrean command berstatus 'queued' yang belum expired dari SQLite saat startup."""
    now_epoch = time.time() if now_epoch is None else float(now_epoch)
    now_iso = now_iso or _now_wita_iso()
    out = {}
    try:
        with closing(db_fn()) as conn, conn:
            expire_stale_commands_conn(conn, now_epoch=now_epoch, now_iso=now_iso)
            rows = conn.execute(
                """SELECT id, agent_id, action, target, requested_by, created_at
                   FROM commands
                   WHERE status = 'queued'
                   ORDER BY created_epoch ASC"""
            ).fetchall()
            for r in rows:
                aid = str(r["agent_id"])
                out.setdefault(aid, []).append(
                    {
                        "id": r["id"],
                        "agent_id": aid,
                        "action": r["action"],
                        "target": r["target"],
                        "by": r["requested_by"],
                        "ts": r["created_at"],
                    }
                )
    except Exception as exc:
        print(f"load_queued_commands error: {exc}", flush=True)
    return out


def persist_queued_command(db_fn, command, ttl_secs=COMMAND_TTL_DEFAULT, now_epoch=None, now_iso=None):
    """Simpan command baru ke tabel SQLite `commands` dan kembalikan dict command lengkap."""
    now_epoch = time.time() if now_epoch is None else float(now_epoch)
    now_iso = now_iso or command.get("ts") or _now_wita_iso()
    cmd_id = str(command.get("id") or f"cmd_{uuid.uuid4().hex[:12]}").strip()
    aid = str(command["agent_id"]).strip()
    action = str(command["action"]).strip()
    target = str(command["target"]).strip()
    by = str(command.get("by") or "dashboard").strip()[:120]
    try:
        ttl = max(30, min(int(ttl_secs or COMMAND_TTL_DEFAULT), 86400))
    except (TypeError, ValueError):
        ttl = COMMAND_TTL_DEFAULT

    entry = {
        **command,
        "id": cmd_id,
        "agent_id": aid,
        "action": action,
        "target": target,
        "by": by,
        "ts": now_iso,
    }
    try:
        with closing(db_fn()) as conn, conn:
            expire_stale_commands_conn(conn, now_epoch=now_epoch, now_iso=now_iso)
            conn.execute(
                """INSERT OR REPLACE INTO commands
                   (id, agent_id, action, target, status, requested_by, created_at, created_epoch,
                    delivered_at, completed_at, output, ttl_secs)
                   VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, '', '', '', ?)""",
                (cmd_id, aid, action, target, by, now_iso, now_epoch, ttl),
            )
            conn.execute(
                "DELETE FROM commands WHERE id IN ("
                "SELECT id FROM commands ORDER BY created_epoch DESC LIMIT -1 OFFSET ?)",
                (COMMAND_MAX_ROWS,),
            )
    except Exception as exc:
        print(f"persist_queued_command error: {exc}", flush=True)
    return entry


def mark_commands_delivered(db_fn, agent_id, drained_cmds, now_epoch=None, now_iso=None, snapshot_epoch=None):
    """Tandai command yang di-drain oleh agent sebagai 'delivered' di SQLite."""
    now_epoch = time.time() if now_epoch is None else float(now_epoch)
    cutoff_epoch = now_epoch if snapshot_epoch is None else float(snapshot_epoch)
    now_iso = now_iso or _now_wita_iso()
    delivered_ids = [str(c.get("id")) for c in (drained_cmds or []) if c.get("id")]
    try:
        with closing(db_fn()) as conn, conn:
            expire_stale_commands_conn(conn, now_epoch=now_epoch, now_iso=now_iso)
            for cid in delivered_ids:
                conn.execute(
                    """UPDATE commands
                       SET status = 'delivered', delivered_at = ?
                       WHERE id = ? AND agent_id = ?""",
                    (now_iso, cid, str(agent_id)),
                )
            # Sinkronkan baris 'queued' yatim sebelum snapshot_epoch (hindari race dengan command baru)
            if delivered_ids:
                placeholders = ",".join("?" * len(delivered_ids))
                conn.execute(
                    f"""UPDATE commands
                        SET status = 'expired', completed_at = ?
                        WHERE agent_id = ? AND status = 'queued'
                          AND created_epoch < ? AND id NOT IN ({placeholders})""",
                    [now_iso, str(agent_id), cutoff_epoch, *delivered_ids],
                )
            else:
                conn.execute(
                    """UPDATE commands
                       SET status = 'expired', completed_at = ?
                       WHERE agent_id = ? AND status = 'queued' AND created_epoch < ?""",
                    (now_iso, str(agent_id), cutoff_epoch),
                )
    except Exception as exc:
        print(f"mark_commands_delivered error: {exc}", flush=True)


def ack_command(db_fn, agent_id, cmd_id="", status="", ok=None, output="", in_memory_commands=None, now_iso=None):
    """Catat hasil eksekusi command (ACK) dari soar-agent."""
    now_iso = now_iso or _now_wita_iso()
    aid = str(agent_id or "").strip()
    if not aid:
        return None, "agent_id wajib diisi"
    norm_status = str(status or "").strip().lower()
    if not norm_status and ok is not None:
        norm_status = "succeeded" if bool(ok) else "failed"
    if norm_status in ("ok", "success", "completed", "done"):
        norm_status = "succeeded"
    elif norm_status in ("error", "err", "fail"):
        norm_status = "failed"
    if norm_status not in ("succeeded", "failed"):
        return None, "status ACK harus 'succeeded' atau 'failed'"

    clean_out = _redact_text(output, max_len=2000)
    clean_id = str(cmd_id or "").strip()

    try:
        with closing(db_fn()) as conn, conn:
            if clean_id:
                row = conn.execute(
                    "SELECT * FROM commands WHERE id = ? AND agent_id = ?",
                    (clean_id, aid),
                ).fetchone()
            else:
                row = conn.execute(
                    """SELECT * FROM commands
                       WHERE agent_id = ? AND status IN ('delivered', 'queued')
                       ORDER BY created_epoch DESC LIMIT 1""",
                    (aid,),
                ).fetchone()
            if not row:
                return None, "command tidak ditemukan untuk agent ini"

            target_id = row["id"]
            delivered_at = row["delivered_at"] or now_iso
            conn.execute(
                """UPDATE commands
                   SET status = ?, delivered_at = ?, completed_at = ?, output = ?
                   WHERE id = ?""",
                (norm_status, delivered_at, now_iso, clean_out, target_id),
            )
            updated = conn.execute(
                "SELECT * FROM commands WHERE id = ?", (target_id,)
            ).fetchone()
            if isinstance(in_memory_commands, dict) and aid in in_memory_commands:
                in_memory_commands[aid] = [
                    c for c in in_memory_commands.get(aid, []) if c.get("id") != target_id
                ]
                if not in_memory_commands[aid]:
                    in_memory_commands.pop(aid, None)
            return dict(updated), None
    except Exception as exc:
        return None, str(exc)


def list_command_history(db_fn, agent_id=None, status=None, action=None, limit=100):
    """Daftar riwayat command beserta ringkasan status."""
    try:
        safe_limit = max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        safe_limit = 100

    where = []
    params = []
    if agent_id and str(agent_id).strip().lower() not in ("", "all"):
        where.append("agent_id = ?")
        params.append(str(agent_id).strip())
    if status and str(status).strip().lower() not in ("", "all"):
        where.append("status = ?")
        params.append(str(status).strip().lower())
    if action and str(action).strip().lower() not in ("", "all"):
        where.append("LOWER(action) = ?")
        params.append(str(action).strip().lower())
    clause = (" WHERE " + " AND ".join(where)) if where else ""

    counts = {s: 0 for s in COMMAND_STATUSES}
    rows = []
    try:
        with closing(db_fn()) as conn, conn:
            expire_stale_commands_conn(conn)
            for r in conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM commands GROUP BY status"
            ).fetchall():
                st = str(r["status"] or "")
                if st in counts:
                    counts[st] = int(r["cnt"] or 0)
            cur = conn.execute(
                f"SELECT * FROM commands{clause} ORDER BY created_epoch DESC LIMIT ?",
                [*params, safe_limit],
            )
            rows = [dict(r) for r in cur.fetchall()]
    except Exception as exc:
        print(f"list_command_history error: {exc}", flush=True)

    return {
        "commands": rows,
        "counts": counts,
        "total": sum(counts.values()),
    }


def sync_agent_quarantine_manifest(db_fn, agent_id, items, now_iso=None):
    """Sinkronkan snapshot manifest.json karantina dari heartbeat agent."""
    aid = str(agent_id or "").strip()
    if not aid or not isinstance(items, list):
        return 0
    now_iso = now_iso or _now_wita_iso()
    cleaned = []
    seen_targets = set()
    for raw in items[:200]:
        if not isinstance(raw, dict):
            continue
        orig = str(raw.get("original") or "").strip()[:512]
        qpath = str(raw.get("quarantined") or "").strip()[:512]
        if not orig or not qpath or orig in seen_targets:
            continue
        seen_targets.add(orig)
        try:
            ts_val = float(raw.get("timestamp") or 0)
        except (TypeError, ValueError):
            ts_val = 0.0
        # Timestamp negatif atau nol ditangani aman ke ISO WITA
        if ts_val > 0:
            q_iso = datetime.fromtimestamp(ts_val, tz=WITA).isoformat()
        else:
            q_iso = now_iso
        cleaned.append((aid, orig, qpath, q_iso, ts_val, now_iso))

    try:
        with closing(db_fn()) as conn, conn:
            conn.execute("DELETE FROM agent_quarantine_manifest WHERE agent_id = ?", (aid,))
            if cleaned:
                conn.executemany(
                    """INSERT INTO agent_quarantine_manifest
                       (agent_id, target, quarantined_path, quarantined_at, quarantined_epoch, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    cleaned,
                )
        return len(cleaned)
    except Exception as exc:
        print(f"sync_agent_quarantine_manifest error: {exc}", flush=True)
        return 0


def remove_agent_quarantine_manifest(db_fn, agent_id, target):
    """Hapus satu entri manifest karantina di DB saat agent melaporkan ACK restore sukses."""
    aid = str(agent_id or "").strip()
    tgt = str(target or "").strip()
    if not aid or not tgt:
        return
    try:
        with closing(db_fn()) as conn, conn:
            conn.execute(
                "DELETE FROM agent_quarantine_manifest WHERE agent_id = ? AND (target = ? OR quarantined_path = ?)",
                (aid, tgt, tgt),
            )
    except Exception as exc:
        print(f"remove_agent_quarantine_manifest error: {exc}", flush=True)


def list_quarantined_files(db_fn, agent_id=None, limit=200):
    """Daftar berkas terkarantina aktif gabungan manifest agent & command `quarantine`/`restore` sukses."""
    try:
        safe_limit = max(1, min(int(limit or 200), 500))
    except (TypeError, ValueError):
        safe_limit = 200

    aid_filter = (
        str(agent_id).strip()
        if agent_id and str(agent_id).strip().lower() not in ("", "all")
        else None
    )

    where = ["LOWER(action) IN ('quarantine', 'restore')", "status = 'succeeded'"]
    params = []
    if aid_filter:
        where.append("agent_id = ?")
        params.append(aid_filter)
    clause = " WHERE " + " AND ".join(where)

    active = {}
    qpath_to_target = {}
    try:
        with closing(db_fn()) as conn:
            try:
                for mr_q in conn.execute("SELECT agent_id, target, quarantined_path FROM agent_quarantine_manifest").fetchall():
                    m_aid = str(mr_q["agent_id"] or "").strip()
                    m_tgt = str(mr_q["target"] or "").strip()
                    m_qp = str(mr_q["quarantined_path"] or "").strip()
                    if m_aid and m_tgt and m_qp:
                        qpath_to_target[(m_aid, m_qp)] = m_tgt
            except Exception:
                pass
            rows = conn.execute(
                f"SELECT * FROM commands{clause} ORDER BY created_epoch ASC, id ASC",
                params,
            ).fetchall()
            for r in rows:
                act = str(r["action"] or "").strip().lower()
                aid = str(r["agent_id"] or "").strip()
                tgt = str(r["target"] or "").strip()
                if not aid or not tgt:
                    continue
                key = (aid, tgt)
                if act == "quarantine":
                    out_txt = str(r["output"] or "").strip()
                    if out_txt.startswith("quarantined ") and " to " in out_txt:
                        qp = out_txt.split(" to ", 1)[1].strip()
                        if qp:
                            qpath_to_target[(aid, qp)] = tgt
                    active[key] = {
                        "command_id": r["id"],
                        "agent_id": aid,
                        "target": tgt,
                        "quarantined_at": r["completed_at"] or r["created_at"],
                        "requested_by": r["requested_by"] or "-",
                        "output": r["output"] or "",
                        "epoch": float(r["created_epoch"] or 0),
                    }
                elif act == "restore":
                    active.pop(key, None)
                    orig_tgt = qpath_to_target.get(key)
                    if orig_tgt:
                        active.pop((aid, orig_tgt), None)

            m_clause = " WHERE agent_id = ?" if aid_filter else ""
            m_params = [aid_filter] if aid_filter else []
            m_rows = conn.execute(
                f"SELECT * FROM agent_quarantine_manifest{m_clause} ORDER BY quarantined_epoch DESC",
                m_params,
            ).fetchall()
            for mr in m_rows:
                aid = str(mr["agent_id"] or "").strip()
                tgt = str(mr["target"] or "").strip()
                if not aid or not tgt:
                    continue
                key = (aid, tgt)
                if key in active:
                    if not active[key].get("output") and mr["quarantined_path"]:
                        active[key]["output"] = str(mr["quarantined_path"])
                else:
                    active[key] = {
                        "command_id": "manifest",
                        "agent_id": aid,
                        "target": tgt,
                        "quarantined_at": mr["quarantined_at"] or mr["updated_at"] or "",
                        "requested_by": "agent-manifest",
                        "output": mr["quarantined_path"] or "",
                        "epoch": float(mr["quarantined_epoch"] or 0),
                    }
    except Exception as exc:
        print(f"list_quarantined_files error: {exc}", flush=True)

    items = sorted(active.values(), key=lambda x: x["epoch"], reverse=True)
    for item in items:
        item.pop("epoch", None)
    return {
        "files": items[:safe_limit],
        "total": len(items),
    }


# ---------------------------------------------------------------------------
# 2. Centralized Tamper-Evident Audit Trail (SHA-256 Hash Chain)
# ---------------------------------------------------------------------------
def compute_audit_hash(prev_hash, ts, actor, role, action, target, status, ip, detail):
    raw = f"{prev_hash}|{ts}|{actor}|{role}|{action}|{target}|{status}|{ip}|{detail}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_audit_log(
    db_fn,
    action,
    target="",
    status="ok",
    detail="",
    actor="system",
    role="",
    ip="",
    now_iso=None,
):
    """Tambahkan 1 entri audit trail dengan hash-chain SHA-256."""
    ts = now_iso or _now_wita_iso()
    clean_actor = _redact_text(actor or "system", max_len=120) or "system"
    clean_role = _redact_text(role, max_len=40)
    clean_action = _redact_text(action, max_len=80) or "unknown"
    clean_target = _redact_text(target, max_len=256)
    clean_status = _redact_text(status or "ok", max_len=32) or "ok"
    clean_ip = _redact_text(ip, max_len=64)
    if isinstance(detail, (dict, list)):
        clean_detail = _redact_text(json.dumps(detail, ensure_ascii=False), max_len=1500)
    else:
        clean_detail = _redact_text(detail, max_len=1500)

    with AUDIT_LOCK:
        try:
            with closing(db_fn()) as conn, conn:
                last_row = conn.execute(
                    "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(last_row["entry_hash"]) if last_row else "GENESIS"
                entry_hash = compute_audit_hash(
                    prev_hash,
                    ts,
                    clean_actor,
                    clean_role,
                    clean_action,
                    clean_target,
                    clean_status,
                    clean_ip,
                    clean_detail,
                )
                cur = conn.execute(
                    """INSERT INTO audit_logs
                       (ts, actor, role, action, target, status, ip, detail, prev_hash, entry_hash)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        ts,
                        clean_actor,
                        clean_role,
                        clean_action,
                        clean_target,
                        clean_status,
                        clean_ip,
                        clean_detail,
                        prev_hash,
                        entry_hash,
                    ),
                )
                row_id = cur.lastrowid
                conn.execute(
                    "DELETE FROM audit_logs WHERE id IN ("
                    "SELECT id FROM audit_logs ORDER BY id DESC LIMIT -1 OFFSET ?)",
                    (AUDIT_MAX_ROWS,),
                )
                return {
                    "id": row_id,
                    "ts": ts,
                    "actor": clean_actor,
                    "role": clean_role,
                    "action": clean_action,
                    "target": clean_target,
                    "status": clean_status,
                    "ip": clean_ip,
                    "detail": clean_detail,
                    "prev_hash": prev_hash,
                    "entry_hash": entry_hash,
                }
        except Exception as exc:
            print(f"append_audit_log error: {exc}", flush=True)
            return None


def verify_audit_chain(db_fn, max_verify=5000):
    """Verifikasi integritas rantai SHA-256 pada tabel `audit_logs`."""
    with AUDIT_LOCK:
        try:
            with closing(db_fn()) as conn:
                rows = conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id ASC LIMIT ?",
                    (max_verify,),
                ).fetchall()
            if not rows:
                return {"chain_valid": True, "verified_count": 0, "broken_at_id": None}
            prev_expected = None
            for idx, r in enumerate(rows):
                if idx == 0:
                    prev_expected = r["prev_hash"]
                elif r["prev_hash"] != prev_expected:
                    return {
                        "chain_valid": False,
                        "verified_count": idx,
                        "broken_at_id": r["id"],
                    }
                computed = compute_audit_hash(
                    r["prev_hash"],
                    r["ts"],
                    r["actor"],
                    r["role"],
                    r["action"],
                    r["target"],
                    r["status"],
                    r["ip"],
                    r["detail"],
                )
                if computed != r["entry_hash"]:
                    return {
                        "chain_valid": False,
                        "verified_count": idx,
                        "broken_at_id": r["id"],
                    }
                prev_expected = r["entry_hash"]
            return {
                "chain_valid": True,
                "verified_count": len(rows),
                "broken_at_id": None,
            }
        except Exception as exc:
            print(f"verify_audit_chain error: {exc}", flush=True)
            return {"chain_valid": False, "verified_count": 0, "broken_at_id": -1, "error": str(exc)}


def query_audit_logs(db_fn, limit=100, action=None, actor=None, status=None, q=None, verify=True):
    try:
        safe_limit = max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        safe_limit = 100

    where = []
    params = []
    if action and str(action).strip().lower() not in ("", "all"):
        where.append("action = ?")
        params.append(str(action).strip())
    if actor and str(actor).strip().lower() not in ("", "all"):
        where.append("LOWER(actor) LIKE ?")
        params.append(f"%{str(actor).strip().lower()}%")
    if status and str(status).strip().lower() not in ("", "all"):
        where.append("status = ?")
        params.append(str(status).strip().lower())
    if q and str(q).strip():
        like = f"%{str(q).strip()}%"
        where.append("(action LIKE ? OR actor LIKE ? OR target LIKE ? OR detail LIKE ? OR ip LIKE ?)")
        params.extend([like] * 5)

    clause = (" WHERE " + " AND ".join(where)) if where else ""
    logs = []
    total = 0
    actions_summary = []
    try:
        with closing(db_fn()) as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM audit_logs{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM audit_logs{clause} ORDER BY id DESC LIMIT ?",
                [*params, safe_limit],
            ).fetchall()
            logs = [dict(r) for r in rows]
            act_rows = conn.execute(
                "SELECT action, COUNT(*) AS cnt FROM audit_logs GROUP BY action ORDER BY cnt DESC LIMIT 30"
            ).fetchall()
            actions_summary = [{"action": r["action"], "count": r["cnt"]} for r in act_rows]
    except Exception as exc:
        print(f"query_audit_logs error: {exc}", flush=True)
        return {
            "logs": [],
            "total": 0,
            "actions": [],
            "chain_valid": False,
            "verified_count": 0,
            "broken_at_id": -1,
            "error": str(exc),
        }

    chain_info = verify_audit_chain(db_fn) if verify else {"chain_valid": True, "verified_count": 0, "broken_at_id": None}
    return {
        "logs": logs,
        "total": total,
        "actions": actions_summary,
        **chain_info,
    }


# ---------------------------------------------------------------------------
# 3. Alert Triage Lifecycle
# ---------------------------------------------------------------------------
def upsert_triage(db_fn, event_keys, status, assignee=None, note=None, updated_by="analyst", now_iso=None):
    norm_status = str(status or "").strip().lower()
    if norm_status not in TRIAGE_STATUSES:
        raise ValueError(f"status triage harus salah satu dari: {', '.join(TRIAGE_STATUSES)}")

    if isinstance(event_keys, str):
        raw_keys = [event_keys]
    elif isinstance(event_keys, list):
        raw_keys = event_keys
    else:
        raise ValueError("event_key atau event_keys wajib diisi")

    keys = []
    for k in raw_keys[:200]:
        ck = str(k or "").strip()[:256]
        if ck and ck not in keys:
            keys.append(ck)
    if not keys:
        raise ValueError("event_key tidak boleh kosong")

    clean_assignee = _redact_text(assignee, max_len=120) if assignee is not None else None
    clean_note = _redact_text(note, max_len=1000) if note is not None else None
    clean_by = _redact_text(updated_by or "analyst", max_len=120)
    ts = now_iso or _now_wita_iso()

    updated_items = []
    with TRIAGE_LOCK:
        with closing(db_fn()) as conn, conn:
            for ek in keys:
                prev = conn.execute(
                    "SELECT assignee, note FROM alert_triage WHERE event_key = ?", (ek,)
                ).fetchone()
                if assignee is not None:
                    final_assignee = clean_assignee
                else:
                    prev_assignee = prev["assignee"] if prev else ""
                    final_assignee = prev_assignee or clean_by
                if note is not None:
                    final_note = clean_note
                else:
                    final_note = prev["note"] if prev else ""
                conn.execute(
                    """INSERT INTO alert_triage (event_key, status, assignee, note, updated_by, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(event_key) DO UPDATE SET
                           status = excluded.status,
                           assignee = excluded.assignee,
                           note = excluded.note,
                           updated_by = excluded.updated_by,
                           updated_at = excluded.updated_at""",
                    (ek, norm_status, final_assignee, final_note, clean_by, ts),
                )
                updated_items.append(
                    {
                        "event_key": ek,
                        "status": norm_status,
                        "assignee": final_assignee,
                        "note": final_note,
                        "updated_by": clean_by,
                        "updated_at": ts,
                    }
                )
    return {"ok": True, "updated": len(updated_items), "items": updated_items}


def list_triage(db_fn, status=None, assignee=None, limit=500):
    try:
        safe_limit = max(1, min(int(limit or 500), 2000))
    except (TypeError, ValueError):
        safe_limit = 500
    where = []
    params = []
    if status and str(status).strip().lower() not in ("", "all"):
        where.append("status = ?")
        params.append(str(status).strip().lower())
    if assignee and str(assignee).strip():
        where.append("LOWER(assignee) = ?")
        params.append(str(assignee).strip().lower())
    clause = (" WHERE " + " AND ".join(where)) if where else ""

    counts = {s: 0 for s in TRIAGE_STATUSES}
    items = []
    try:
        with closing(db_fn()) as conn:
            for r in conn.execute("SELECT status, COUNT(*) AS cnt FROM alert_triage GROUP BY status").fetchall():
                st = str(r["status"] or "")
                if st in counts:
                    counts[st] = int(r["cnt"] or 0)
            rows = conn.execute(
                f"SELECT * FROM alert_triage{clause} ORDER BY updated_at DESC LIMIT ?",
                [*params, safe_limit],
            ).fetchall()
            items = [dict(r) for r in rows]
    except Exception as exc:
        print(f"list_triage error: {exc}", flush=True)
    return {"items": items, "counts": counts}


_CHAIN_HASH_RE = re.compile(r"^chain:([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)$", re.IGNORECASE)


def parse_chain_rule_from_hash(raw_hash):
    """Ekstrak `(rule_id, agent_id)` dari hash sintetis `chain:<rule_id>:<agent_id>`."""
    m = _CHAIN_HASH_RE.match(str(raw_hash or "").strip())
    if not m:
        return "", ""
    return m.group(1), m.group(2)


def _parse_utc_dt(raw_ts):
    """Parse ISO-8601 timestamp ke datetime UTC aware (atau None jika tidak valid)."""
    txt = str(raw_ts or "").strip()
    if not txt:
        return None
    try:
        dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def event_ids_for_target(db_fn, agent_id, target, limit=20):
    """Return ids of the agent's latest events about this file path or URL/domain, except closed ones."""
    if not (agent_id and target):
        return []
    try:
        with closing(db_fn()) as conn:
            rows = conn.execute(
                """SELECT id FROM events
                   WHERE source = 'soar' AND agent_id = ?
                     AND (path = ? OR url = ? OR INSTR(url, ?) > 0)
                     AND id NOT IN (SELECT event_key FROM alert_triage
                                    WHERE status IN ('false_positive', 'resolved'))
                   ORDER BY ts DESC LIMIT ?""",
                (agent_id, target, target, target, limit),
            ).fetchall()
    except Exception as exc:
        print(f"event_ids_for_target query error: {exc}", flush=True)
        return []
    return [str(r["id"]) for r in rows if r["id"]]


def sync_decision_triage(
    db_fn,
    *,
    agent_id="",
    event_hash="",
    event_id="",
    target="",
    triage_status,
    note="",
    updated_by="soar-hitl",
    max_ts_utc=None,
    force_upsert=False,
):
    """Sinkronkan status triage untuk keputusan HITL/SOAR termasuk event process_chain terkait."""
    norm_aid = str(agent_id or "").strip()
    if norm_aid.isdigit():
        norm_aid = norm_aid.zfill(3)
    norm_hash = str(event_hash or "").strip().lower()
    chain_rule, chain_aid = parse_chain_rule_from_hash(event_hash)
    keys = []
    ev_id_clean = str(event_id or "").strip()
    if ev_id_clean:
        keys.append(ev_id_clean)
    if not chain_rule and triage_status == "contained":
        # Containment covers one file, not every copy with the same hash.
        keys.extend(k for k in event_ids_for_target(db_fn, norm_aid, target) if k not in keys)
    elif not chain_rule:
        for cand in (
            f"{norm_aid}:{norm_hash}" if (norm_aid and norm_aid != "-" and norm_hash) else "",
            norm_hash,
        ):
            if cand and cand not in keys:
                keys.append(cand)

    target_aid = norm_aid if (norm_aid and norm_aid != "-") else (
        chain_aid.zfill(3) if chain_aid.isdigit() else chain_aid
    )
    if chain_rule and target_aid:
        cutoff_str = max_ts_utc or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        cutoff_dt = _parse_utc_dt(cutoff_str)
        try:
            with closing(db_fn()) as conn:
                rows = conn.execute(
                    """SELECT id, ts FROM events
                       WHERE source = 'soar' AND agent_id = ? AND rule_id = ?
                       ORDER BY ts DESC LIMIT 200""",
                    (target_aid, chain_rule),
                ).fetchall()
            for r in rows:
                row_ts_str = str(r["ts"] or "")
                row_dt = _parse_utc_dt(row_ts_str)
                if cutoff_dt is not None and row_dt is not None:
                    if row_dt > cutoff_dt:
                        continue
                elif row_ts_str and row_ts_str > cutoff_str:
                    continue
                rid = str(r["id"] or "").strip()
                if rid and rid not in keys:
                    keys.append(rid)
        except Exception as exc:
            print(f"sync_decision_triage query error: {exc}", flush=True)

    if not keys:
        return 0
    if force_upsert:
        res = upsert_triage(
            db_fn,
            event_keys=keys,
            status=triage_status,
            assignee=updated_by,
            note=note if note else None,
            updated_by=updated_by,
        )
        return int(res.get("updated") or 0)
    return auto_sync_triage_if_unset(
        db_fn,
        keys,
        triage_status,
        note=note,
        updated_by=updated_by,
    )


def auto_sync_triage_if_unset(db_fn, event_keys, status, note="", updated_by="soar-auto", now_iso=None):
    """Sinkronkan status triage otomatis hanya jika analis belum menetapkan status manual."""
    norm_status = str(status or "").strip().lower()
    if norm_status not in TRIAGE_STATUSES:
        return 0
    raw_keys = [event_keys] if isinstance(event_keys, str) else list(event_keys or [])
    keys = [str(k or "").strip()[:256] for k in raw_keys[:200] if str(k or "").strip()]
    if not keys:
        return 0
    clean_note = _redact_text(note, max_len=1000)
    clean_by = _redact_text(updated_by or "soar-auto", max_len=120)
    ts = now_iso or _now_wita_iso()
    inserted = 0
    with TRIAGE_LOCK:
        with closing(db_fn()) as conn, conn:
            for ek in keys:
                cur = conn.execute(
                    """INSERT OR IGNORE INTO alert_triage
                       (event_key, status, assignee, note, updated_by, updated_at)
                       VALUES (?, ?, '', ?, ?, ?)""",
                    (ek, norm_status, clean_note, clean_by, ts),
                )
                inserted += cur.rowcount or 0
    return inserted


def promote_contained_to_resolved(db_fn, event_keys, note="", updated_by="soar-auto", now_iso=None):
    """Promosikan status triage 'contained' menjadi 'resolved' saat pemulihan selesai."""
    raw_keys = [event_keys] if isinstance(event_keys, str) else list(event_keys or [])
    keys = [str(k or "").strip()[:256] for k in raw_keys[:200] if str(k or "").strip()]
    if not keys:
        return 0
    clean_note = _redact_text(note, max_len=1000)
    clean_by = _redact_text(updated_by or "soar-auto", max_len=120)
    ts = now_iso or _now_wita_iso()
    updated = 0
    with TRIAGE_LOCK:
        with closing(db_fn()) as conn, conn:
            placeholders = ",".join("?" * len(keys))
            cur = conn.execute(
                f"""UPDATE alert_triage
                    SET status = 'resolved',
                        note = CASE WHEN ? != '' THEN ? ELSE note END,
                        updated_by = ?,
                        updated_at = ?
                    WHERE status = 'contained' AND event_key IN ({placeholders})""",
                [clean_note, clean_note, clean_by, ts, *keys],
            )
            updated = cur.rowcount or 0
    return updated


def enrich_events_with_triage(db_fn, events):
    """Perkaya list event dict dengan kolom `triage_status`, `triage_assignee`, `triage_note`."""
    if not events:
        return events
    triage_map = {}
    try:
        with closing(db_fn()) as conn:
            for r in conn.execute("SELECT * FROM alert_triage").fetchall():
                triage_map[str(r["event_key"])] = dict(r)
    except Exception:
        pass

    out = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        item = dict(ev)
        ev_id = str(item.get("id") or "").strip()
        aid = str(item.get("agent_id") or "").strip()
        h = str(item.get("hash") or "").strip().lower()
        comp_key = f"{aid}:{h}" if (aid and h) else ""
        hash_rec = (triage_map.get(comp_key) if comp_key else None) or (triage_map.get(h) if h else None)
        if hash_rec and hash_rec["status"] == "contained":
            hash_rec = None  # older versions stored containment per hash
        t_rec = triage_map.get(ev_id) or hash_rec
        if t_rec:
            item["triage_status"] = t_rec["status"]
            item["triage_assignee"] = t_rec.get("assignee", "")
            item["triage_note"] = t_rec.get("note", "")
            item["triage_updated_by"] = t_rec.get("updated_by", "")
            item["triage_updated_at"] = t_rec.get("updated_at", "")
        else:
            ev_status = str(item.get("status") or "").strip().lower()
            default_triage = (
                "contained"
                if ev_status in ("quarantined", "sinkholed", "blocked", "analyst-quarantine", "analyst-sinkhole")
                else "false_positive"
                if ev_status == "analyst-fp"
                else "investigating"
                if ev_status == "analyst-ack"
                else "new"
            )
            item.setdefault("triage_status", default_triage)
            item.setdefault("triage_assignee", "")
            item.setdefault("triage_note", "")
        out.append(item)
    return out


_RISK_LABELS = {
    "high": "Tinggi",
    "medium": "Sedang",
    "low": "Rendah",
}


def default_agent_risk(window_days=7):
    """Struktur risiko default (Rendah / Hijau) untuk host tanpa alert signifikan."""
    return {
        "level": "low",
        "label": "Rendah",
        "score": 0,
        "window_days": window_days,
        "active_alerts": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "unverified": 0,
        "resolved": 0,
    }


def _classify_host_risk(counts, window_days=7):
    ac = counts["critical"]
    ah = counts["high"]
    am = counts["medium"]
    au = counts["unverified"]
    res = counts["resolved"]
    if ac >= 1 or ah >= 3 or (ah >= 1 and am >= 3):
        level = "high"
    elif ah >= 1 or am >= 1 or au >= 2 or res >= 1:
        level = "medium"
    else:
        level = "low"
    score = min(100, ac * 40 + ah * 20 + am * 10 + au * 5 + res * 5)
    return {
        "level": level,
        "label": _RISK_LABELS[level],
        "score": score,
        "window_days": window_days,
        "active_alerts": ac + ah + am + au,
        "critical": ac,
        "high": ah,
        "medium": am,
        "unverified": au,
        "resolved": res,
    }


def compute_agent_risk_map(db_fn, window_days=7):
    """Hitung tingkat kerentanan (low/medium/high) per agent_id dari SQLite events + alert_triage."""
    since_iso = (
        (datetime.now(timezone.utc) - timedelta(days=max(1, int(window_days))))
        .isoformat()
        .replace("+00:00", "Z")
    )
    rows = []
    try:
        with closing(db_fn()) as conn:
            raw = conn.execute(
                """SELECT id, agent_id, hash, severity, status
                   FROM events
                   WHERE source = 'soar' AND ts >= ? AND agent_id IS NOT NULL AND agent_id != ''""",
                (since_iso,),
            ).fetchall()
            rows = [dict(r) for r in raw]
    except Exception:
        return {}

    if not rows:
        return {}

    enriched = enrich_events_with_triage(db_fn, rows)
    buckets = {}
    for ev in enriched:
        aid = str(ev.get("agent_id") or "").strip()
        if not aid:
            continue
        triage = str(ev.get("triage_status") or "new").strip().lower()
        if triage == "false_positive":
            continue
        sev = str(ev.get("severity") or "INFO").strip().upper()
        if sev not in ("CRITICAL", "HIGH", "MEDIUM", "UNVERIFIED"):
            continue
        b = buckets.setdefault(
            aid, {"critical": 0, "high": 0, "medium": 0, "unverified": 0, "resolved": 0}
        )
        if triage in ("contained", "resolved"):
            if sev in ("CRITICAL", "HIGH", "MEDIUM"):
                b["resolved"] += 1
            continue
        if sev == "CRITICAL":
            b["critical"] += 1
        elif sev == "HIGH":
            b["high"] += 1
        elif sev == "MEDIUM":
            b["medium"] += 1
        elif sev == "UNVERIFIED":
            b["unverified"] += 1

    return {
        aid: _classify_host_risk(counts, window_days=window_days)
        for aid, counts in buckets.items()
    }


# ---------------------------------------------------------------------------
# 4. Dashboard HITL Decision Queue Integration (`alert-log` :8091)
# ---------------------------------------------------------------------------
def _alert_log_base_url():
    raw = os.environ.get("ALERT_LOG_URL", "").strip()
    if raw:
        return raw.rstrip("/")
    health_url = os.environ.get("ALERT_LOG_HEALTH_URL", "http://127.0.0.1:8091/healthz").strip()
    if health_url.endswith("/healthz"):
        return health_url[: -len("/healthz")].rstrip("/")
    return "http://127.0.0.1:8091"


def _alert_log_request(path, method="GET", payload=None, timeout=8):
    base = _alert_log_base_url()
    token = os.environ.get("ALERT_LOG_TOKEN", "").strip()
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def fetch_hitl_decisions(include_all=False, limit=100):
    q = f"?limit={max(1, min(int(limit or 100), 500))}"
    if include_all:
        q += "&all=1"
    try:
        _code, data = _alert_log_request(f"/decision/pending{q}", method="GET")
        items = (data.get("items") or data.get("decisions") or []) if isinstance(data, dict) else []
        pending_cnt = sum(
            1
            for d in items
            if isinstance(d, dict)
            and d.get("hitl")
            and str(d.get("severity") or "").upper() != "INFO"
            and d.get("status") in ("pending", "escalated")
        )
        return {
            "ok": True,
            "decisions": items,
            "pending_count": pending_cnt,
            "total": len(items),
        }
    except urllib.error.HTTPError as he:
        body = ""
        try:
            body = he.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        return {"ok": False, "decisions": [], "pending_count": 0, "error": f"alert-log HTTP {he.code}: {body}"}
    except Exception as exc:
        return {"ok": False, "decisions": [], "pending_count": 0, "error": str(exc)}


def resolve_hitl_decision(payload):
    """Kirim penyelesaian keputusan HITL ke `alert-log` (:8091/decision/resolve)."""
    try:
        code, data = _alert_log_request("/decision/resolve", method="POST", payload=payload)
        return code, data
    except urllib.error.HTTPError as he:
        try:
            err_obj = json.loads(he.read().decode("utf-8", errors="replace"))
        except Exception:
            err_obj = {"ok": False, "error": f"alert-log HTTP {he.code}"}
        return he.code, err_obj
    except Exception as exc:
        return 502, {"ok": False, "error": f"Gagal menghubungi alert-log: {exc}"}
