"""Agent enrollment, one-time token pickup, revocation, and token rotation helpers."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hmac
import os
import re
import secrets
import sqlite3
import time
import uuid

from . import locks as _fleet_locks

WITA = timezone(timedelta(hours=8))
DEFAULT_MAX_PENDING_ENROLLMENTS = 50
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def validate_enroll_label(value, field_name="hostname"):
    clean = str(value or "").strip()
    if not clean or not HOSTNAME_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid {field_name}: must be 1-64 characters matching [A-Za-z0-9][A-Za-z0-9._-]*"
        )
    return clean


class EnrollmentCapacityError(ValueError):
    """Dilempar ketika antrean permohonan enrollment pending mencapai batas maksimum."""


def _resolve_max_pending(max_pending=None):
    if max_pending is not None:
        return max(1, int(max_pending))
    raw = os.environ.get("ENROLL_MAX_PENDING", "").strip()
    if raw:
        try:
            return max(1, min(1000, int(raw)))
        except ValueError:
            pass
    return DEFAULT_MAX_PENDING_ENROLLMENTS


def load_enrolled_agents(conn, poll_tokens, valid_agent_id_fn, min_secret_len):
    try:
        cur = conn.execute("SELECT agent_id, poll_token FROM enrolled_agents WHERE status = 'active'")
        count = 0
        for row in cur.fetchall():
            aid = str(row[0]).strip()
            token = str(row[1]).strip()
            if valid_agent_id_fn(aid) and len(token) >= min_secret_len:
                poll_tokens[aid] = token
                count += 1
        if count > 0:
            print(f"enrolled agents dimuat dari database: {count} agent", flush=True)
    except Exception as e:
        print(f"gagal memuat enrolled agents dari database: {e}", flush=True)
    try:
        rev_rows = conn.execute("SELECT agent_id FROM revoked_agents").fetchall()
        for row in rev_rows:
            poll_tokens.pop(str(row[0]).strip(), None)
    except Exception:
        pass


def enroll_request_create(
    db_fn, hash_api_key_fn, hostname, os_name="linux", arch="x86_64", ip="", max_pending=None
):
    raw_host = str(hostname or "").strip()
    clean_host = validate_enroll_label(raw_host or "workstation", "hostname")
    clean_os = (os_name or "linux").strip().lower()[:32]
    clean_arch = (arch or "x86_64").strip()[:32]
    clean_ip = (ip or "").strip()[:64]
    req_id = f"req_{uuid.uuid4().hex[:12]}"
    claim_secret = secrets.token_hex(24)
    claim_secret_hash = hash_api_key_fn(claim_secret)
    created_at = datetime.now(WITA).isoformat()
    cap = _resolve_max_pending(max_pending)

    with closing(db_fn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        pending_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM agent_enrollment_requests WHERE status = 'pending'"
            ).fetchone()[0]
        )
        if pending_count >= cap:
            raise EnrollmentCapacityError(
                f"The enrollment queue is full ({pending_count}/{cap} pending); wait for an admin to approve."
            )
        conn.execute(
            """INSERT INTO agent_enrollment_requests
            (id, hostname, os, arch, ip, status, claim_secret_hash, created_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
            (req_id, clean_host, clean_os, clean_arch, clean_ip, claim_secret_hash, created_at),
        )

    return {
        "request_id": req_id,
        "claim_secret": claim_secret,
        "hostname": clean_host,
        "os": clean_os,
        "arch": clean_arch,
        "ip": clean_ip,
        "status": "pending",
        "created_at": created_at,
    }


def enroll_request_get(db_fn, req_id):
    clean_id = str(req_id).strip()
    if not clean_id:
        return None
    try:
        with closing(db_fn()) as conn:
            row = conn.execute(
                """SELECT id, hostname, os, arch, ip, status, agent_id, poll_token,
                          claim_secret_hash, token_claimed_at, created_at, updated_at, approved_by
                FROM agent_enrollment_requests WHERE id = ?""",
                (clean_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "hostname": row["hostname"],
                "os": row["os"],
                "arch": row["arch"],
                "ip": row["ip"],
                "status": row["status"],
                "agent_id": row["agent_id"],
                "poll_token": row["poll_token"],
                "claim_secret_hash": row["claim_secret_hash"],
                "token_claimed_at": row["token_claimed_at"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "approved_by": row["approved_by"],
            }
    except Exception as e:
        print(f"enroll_request_get error: {e}", flush=True)
        return None


def enroll_claim_status(db_fn, hash_api_key_fn, ts_epoch_fn, req_id, claim_secret=""):
    """Ambil status enrollment dengan one-time pickup poll_token (TTL 15 menit)."""
    req = enroll_request_get(db_fn, req_id)
    if not req:
        return None, 404, "request not found"
    expected_hash = (req.get("claim_secret_hash") or "").strip()
    if expected_hash:
        provided = str(claim_secret or "").strip()
        if not provided or not hmac.compare_digest(hash_api_key_fn(provided), expected_hash):
            return None, 403, "invalid claim_secret"
    poll_token = None
    if req["status"] == "approved" and req.get("poll_token") and not req.get("token_claimed_at"):
        updated_epoch = ts_epoch_fn(req.get("updated_at") or req.get("created_at"))
        if updated_epoch and (time.time() - updated_epoch <= 900):
            now_iso = datetime.now(WITA).isoformat()
            with closing(db_fn()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    """UPDATE agent_enrollment_requests
                       SET poll_token = NULL, token_claimed_at = ?
                       WHERE id = ? AND status = 'approved'
                         AND poll_token IS NOT NULL AND token_claimed_at IS NULL""",
                    (now_iso, req["id"]),
                )
                conn.commit()
                if cur.rowcount == 1:
                    poll_token = req["poll_token"]
    agent_name = f"agent-{req.get('hostname')}"
    if req.get("agent_id"):
        try:
            with closing(db_fn()) as conn:
                erow = conn.execute(
                    "SELECT name FROM enrolled_agents WHERE agent_id = ?",
                    (req.get("agent_id"),),
                ).fetchone()
                if erow and erow[0]:
                    agent_name = str(erow[0])
        except Exception:
            pass
    return {
        "status": req["status"],
        "agent_id": req.get("agent_id"),
        "agent_name": agent_name,
        "poll_token": poll_token,
    }, 200, None


def enroll_requests_list(db_fn, status_filter=None):
    try:
        with closing(db_fn()) as conn:
            if status_filter:
                rows = conn.execute(
                    """SELECT id, hostname, os, arch, ip, status, agent_id, poll_token, created_at, updated_at, approved_by
                    FROM agent_enrollment_requests WHERE status = ? ORDER BY created_at DESC LIMIT 100""",
                    (status_filter,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT id, hostname, os, arch, ip, status, agent_id, poll_token, created_at, updated_at, approved_by
                    FROM agent_enrollment_requests ORDER BY created_at DESC LIMIT 100"""
                ).fetchall()

            return [
                {
                    "id": r["id"],
                    "hostname": r["hostname"],
                    "os": r["os"],
                    "arch": r["arch"],
                    "ip": r["ip"],
                    "status": r["status"],
                    "agent_id": r["agent_id"],
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                    "approved_by": r["approved_by"],
                }
                for r in rows
            ]
    except Exception as e:
        print(f"enroll_requests_list error: {e}", flush=True)
        return []


def next_agent_id(conn, poll_tokens):
    existing_ids = set()
    for k in poll_tokens.keys():
        if str(k).isdigit():
            existing_ids.add(int(k))
    try:
        for row in conn.execute("SELECT agent_id FROM enrolled_agents").fetchall():
            aid = str(row[0]).strip()
            if aid.isdigit():
                existing_ids.add(int(aid))
    except Exception:
        pass

    next_val = (max(existing_ids) + 1) if existing_ids else 4
    return f"{next_val:03d}"


def enroll_request_approve(
    events_db_path,
    poll_tokens,
    valid_agent_id_fn,
    req_id,
    custom_agent_id=None,
    custom_name=None,
    approved_by="admin",
):
    clean_id = str(req_id).strip()
    conn = sqlite3.connect(events_db_path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=10000")
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM agent_enrollment_requests WHERE id = ?", (clean_id,)
        ).fetchone()
        if not row:
            conn.execute("ROLLBACK")
            raise ValueError("Enrollment request not found")
        if row["status"] != "pending":
            conn.execute("ROLLBACK")
            raise ValueError(f"The request is already '{row['status']}'")

        if custom_agent_id and valid_agent_id_fn(str(custom_agent_id).strip()):
            agent_id = str(custom_agent_id).strip()
        else:
            agent_id = next_agent_id(conn, poll_tokens)

        raw_name = str(custom_name or "").strip()
        if raw_name:
            agent_name = validate_enroll_label(raw_name, "agent_name")
        else:
            agent_name = validate_enroll_label(f"agent-{row['hostname']}"[:64], "agent_name")
        poll_token = secrets.token_hex(24)
        now_iso = datetime.now(WITA).isoformat()

        conn.execute(
            """INSERT OR REPLACE INTO enrolled_agents
            (agent_id, hostname, name, poll_token, os, ip, enrolled_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'active')""",
            (agent_id, row["hostname"], agent_name, poll_token, row["os"], row["ip"], now_iso),
        )
        try:
            conn.execute("DELETE FROM revoked_agents WHERE agent_id = ?", (agent_id,))
        except Exception:
            pass

        conn.execute(
            """UPDATE agent_enrollment_requests
            SET status = 'approved', agent_id = ?, poll_token = ?, updated_at = ?, approved_by = ?
            WHERE id = ?""",
            (agent_id, poll_token, now_iso, approved_by, clean_id),
        )
        conn.execute("COMMIT")
        with _fleet_locks.STATE_LOCK:
            poll_tokens[agent_id] = poll_token
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()

    return {
        "request_id": clean_id,
        "status": "approved",
        "agent_id": agent_id,
        "agent_name": agent_name,
        "poll_token": poll_token,
        "approved_at": now_iso,
        "approved_by": approved_by,
    }


def enroll_request_reject(db_fn, req_id, rejected_by="admin"):
    clean_id = str(req_id).strip()
    with closing(db_fn()) as conn, conn:
        row = conn.execute(
            "SELECT * FROM agent_enrollment_requests WHERE id = ?", (clean_id,)
        ).fetchone()
        if not row:
            raise ValueError("Enrollment request not found")
        if row["status"] != "pending":
            raise ValueError(f"The request is already '{row['status']}'")

        now_iso = datetime.now(WITA).isoformat()
        conn.execute(
            """UPDATE agent_enrollment_requests
            SET status = 'rejected', updated_at = ?, approved_by = ?
            WHERE id = ?""",
            (now_iso, rejected_by, clean_id),
        )

    return {"request_id": clean_id, "status": "rejected", "updated_at": now_iso}


def enroll_agent_revoke(
    db_fn,
    poll_tokens,
    heartbeats,
    commands,
    save_state_fn,
    valid_agent_id_fn,
    agent_id,
    revoked_by="admin",
    reason="",
    remove_heartbeat=False,
):
    aid = str(agent_id or "").strip()
    if not valid_agent_id_fn(aid):
        raise ValueError("invalid agent_id")
    now_iso = datetime.now(WITA).isoformat()
    found = False
    with _fleet_locks.STATE_LOCK:
        if aid in poll_tokens:
            poll_tokens.pop(aid, None)
            found = True
        if aid in heartbeats:
            found = True
            if remove_heartbeat:
                heartbeats.pop(aid, None)
            else:
                heartbeats[aid]["last_seen"] = 0
                heartbeats[aid]["revoked"] = True
            save_state_fn(force=True)
    with _fleet_locks.COMMANDS_LOCK:
        commands.pop(aid, None)

    try:
        with closing(db_fn()) as conn, conn:
            cur = conn.execute(
                "UPDATE enrolled_agents SET status = 'revoked' WHERE agent_id = ?",
                (aid,),
            )
            if cur.rowcount > 0:
                found = True
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO revoked_agents (agent_id, revoked_at, revoked_by, reason)
                       VALUES (?, ?, ?, ?)""",
                    (aid, now_iso, revoked_by, str(reason or "")[:256]),
                )
            except Exception:
                pass
            conn.execute(
                """UPDATE agent_enrollment_requests
                   SET status = 'revoked', updated_at = ?, approved_by = ?
                   WHERE agent_id = ? AND status = 'approved'""",
                (now_iso, revoked_by, aid),
            )
            conn.execute(
                """UPDATE commands
                   SET status = 'expired', completed_at = ?, output = 'Agent token revoked'
                   WHERE agent_id = ? AND status = 'queued'""",
                (now_iso, aid),
            )
    except Exception as e:
        print(f"enroll_agent_revoke db error: {e}", flush=True)

    if not found:
        raise ValueError(f"Agent '{aid}' not found")

    return {
        "agent_id": aid,
        "status": "revoked",
        "revoked_at": now_iso,
        "revoked_by": revoked_by,
        "reason": str(reason or "").strip()[:256],
        "removed_from_roster": bool(remove_heartbeat),
    }


def enroll_agent_rotate_token(
    db_fn,
    poll_tokens,
    heartbeats,
    valid_agent_id_fn,
    agent_id,
    rotated_by="admin",
):
    aid = str(agent_id or "").strip()
    if not valid_agent_id_fn(aid):
        raise ValueError("invalid agent_id")
    with _fleet_locks.STATE_LOCK:
        hb = dict(heartbeats.get(aid) or {})
        in_tokens = aid in poll_tokens

    db_row = None
    try:
        with closing(db_fn()) as conn:
            db_row = conn.execute(
                "SELECT * FROM enrolled_agents WHERE agent_id = ?", (aid,)
            ).fetchone()
    except Exception:
        pass

    if not (in_tokens or hb or db_row):
        raise ValueError(f"Agent '{aid}' not found")

    new_token = secrets.token_hex(24)
    now_iso = datetime.now(WITA).isoformat()
    hostname = (db_row["hostname"] if db_row else None) or hb.get("name") or f"agent-{aid}"
    name = (db_row["name"] if db_row else None) or hb.get("name") or f"agent-{aid}"
    os_name = (db_row["os"] if db_row else None) or hb.get("os") or "linux"
    ip_addr = (db_row["ip"] if db_row else None) or hb.get("ip") or ""

    with closing(db_fn()) as conn, conn:
        conn.execute(
            """INSERT INTO enrolled_agents
               (agent_id, hostname, name, poll_token, os, ip, enrolled_at, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'active')
               ON CONFLICT(agent_id) DO UPDATE SET
                   poll_token = excluded.poll_token,
                   status = 'active'""",
            (aid, hostname, name, new_token, os_name, ip_addr, now_iso),
        )

    with _fleet_locks.STATE_LOCK:
        poll_tokens[aid] = new_token
        if aid in heartbeats:
            heartbeats[aid].pop("revoked", None)

    return {
        "agent_id": aid,
        "agent_name": name,
        "poll_token": new_token,
        "token_prefix": f"{new_token[:8]}...{new_token[-4:]}",
        "rotated_at": now_iso,
        "rotated_by": rotated_by,
    }
