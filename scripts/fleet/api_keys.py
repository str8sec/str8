"""Machine-to-machine API key management and external AI agent investigations."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
import time
import uuid

from . import locks as _fleet_locks

WITA = timezone(timedelta(hours=8))
INVESTIGATION_MAX_ROWS = 2000


def hash_api_key(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def api_key_create(db_fn, name, scopes):
    clean_name = (name or "AI Agent").strip()[:100]
    valid_scopes = [
        s.strip()
        for s in (scopes or [])
        if s.strip() in ("read:fleet", "read:intel", "write:actions", "write:investigations", "*")
    ]
    if not valid_scopes:
        valid_scopes = ["read:fleet", "read:intel"]
    scopes_str = ",".join(valid_scopes)

    raw_token = f"soar_live_{secrets.token_hex(24)}"
    key_hash = hash_api_key(raw_token)
    prefix = f"{raw_token[:16]}...{raw_token[-4:]}"
    key_id = f"key_{uuid.uuid4().hex[:12]}"
    created_at = datetime.now(WITA).isoformat()

    with closing(db_fn()) as conn, conn:
        conn.execute(
            """INSERT INTO api_keys
            (id, name, key_hash, prefix, scopes, created_at, last_used_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, NULL, 0)""",
            (key_id, clean_name, key_hash, prefix, scopes_str, created_at),
        )

    return {
        "id": key_id,
        "name": clean_name,
        "token": raw_token,
        "prefix": prefix,
        "scopes": valid_scopes,
        "created_at": created_at,
    }


def api_key_list(db_fn, include_revoked=False):
    try:
        where_clause = "" if include_revoked else "WHERE revoked = 0"
        with closing(db_fn()) as conn:
            rows = conn.execute(
                f"""SELECT id, name, prefix, scopes, created_at, last_used_at, revoked
                FROM api_keys {where_clause} ORDER BY created_at DESC"""
            ).fetchall()
        return [
            {
                "id": r["id"],
                "name": r["name"],
                "prefix": r["prefix"],
                "scopes": [s.strip() for s in r["scopes"].split(",") if s.strip()],
                "created_at": r["created_at"],
                "last_used_at": r["last_used_at"],
                "revoked": bool(r["revoked"]),
            }
            for r in rows
        ]
    except Exception as e:
        print(f"api_key_list error: {e}", flush=True)
        return []


def api_key_revoke(db_fn, key_id):
    try:
        with closing(db_fn()) as conn, conn:
            cur = conn.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", (str(key_id),))
            return cur.rowcount > 0
    except Exception as e:
        print(f"api_key_revoke error: {e}", flush=True)
        return False


def api_key_rotate(db_fn, key_id):
    try:
        raw_token = f"soar_live_{secrets.token_hex(24)}"
        new_hash = hash_api_key(raw_token)
        new_prefix = f"{raw_token[:16]}...{raw_token[-4:]}"
        new_id = f"key_{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(WITA).isoformat()

        with closing(db_fn()) as conn, conn:
            row = conn.execute(
                "SELECT id, name, prefix, scopes, revoked FROM api_keys WHERE id = ?",
                (str(key_id),),
            ).fetchone()
            if not row or row["revoked"]:
                return None
            scopes_str = row["scopes"]
            scopes_list = [s.strip() for s in scopes_str.split(",") if s.strip()]
            conn.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", (str(key_id),))
            conn.execute(
                """INSERT INTO api_keys
                (id, name, key_hash, prefix, scopes, created_at, last_used_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, NULL, 0)""",
                (new_id, row["name"], new_hash, new_prefix, scopes_str, created_at),
            )
            return {
                "id": new_id,
                "name": row["name"],
                "token": raw_token,
                "prefix": new_prefix,
                "scopes": scopes_list,
                "created_at": created_at,
                "rotated_from": str(key_id),
                "old_prefix": row["prefix"],
            }
    except Exception as e:
        print(f"api_key_rotate error: {e}", flush=True)
        return None


def verify_api_key(db_fn, last_touch_map, headers, required_scope=""):
    auth = headers.get("Authorization", "").strip()
    x_api_key = headers.get("X-API-Key", "").strip()
    token = ""
    if auth.startswith("Bearer "):
        token = auth[7:].strip()
    elif x_api_key:
        token = x_api_key

    if not token or not token.startswith("soar_live_"):
        return False, None

    key_hash = hash_api_key(token)
    try:
        with closing(db_fn()) as conn:
            row = conn.execute(
                "SELECT id, name, scopes, revoked FROM api_keys WHERE key_hash = ?",
                (key_hash,),
            ).fetchone()
        if not row or row["revoked"]:
            return False, None

        scopes = [s.strip() for s in row["scopes"].split(",") if s.strip()]
        if required_scope and ("*" not in scopes and required_scope not in scopes):
            return False, None

        now_ts = time.time()
        should_touch = False
        with _fleet_locks.API_KEY_TOUCH_LOCK:
            last_t = last_touch_map.get(row["id"], 0.0)
            if now_ts - last_t >= 60.0:
                last_touch_map[row["id"]] = now_ts
                should_touch = True
        if should_touch:
            now_iso = datetime.now(WITA).isoformat()
            with closing(db_fn()) as conn, conn:
                conn.execute(
                    "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                    (now_iso, row["id"]),
                )

        return True, {"id": row["id"], "name": row["name"], "scopes": scopes}
    except Exception as e:
        print(f"verify_api_key error: {e}", flush=True)
        return False, None


def clean_str_list(val, max_items=25):
    if isinstance(val, str):
        items = [x.strip() for x in val.split(",") if x.strip()]
    elif isinstance(val, list):
        items = [str(x).strip() for x in val if str(x).strip()]
    else:
        items = []
    seen = []
    for item in items:
        clean = item[:256]
        if clean and clean not in seen:
            seen.append(clean)
        if len(seen) >= max_items:
            break
    return seen


def investigation_row_to_dict(row):
    d = dict(row)
    for field in ("mitre_techniques", "target_agent_ids", "target_hashes", "target_paths"):
        raw = d.get(field) or "[]"
        try:
            parsed = json.loads(raw)
            d[field] = parsed if isinstance(parsed, list) else []
        except Exception:
            d[field] = []
    return d


def investigation_create(db_fn, data, created_by=None):
    if not isinstance(data, dict):
        raise ValueError("Payload investigasi harus berupa JSON object")
    title = str(data.get("title", "")).strip()[:200]
    summary = str(data.get("summary", "")).strip()[:2000]
    analysis = str(data.get("analysis", "")).strip()[:12000] or summary
    if not title:
        raise ValueError("title wajib diisi")
    if not summary:
        raise ValueError("summary wajib diisi")

    verdict = str(data.get("verdict", "NEEDS_REVIEW")).strip().upper()
    if verdict not in ("MALICIOUS", "SUSPICIOUS", "BENIGN", "NEEDS_REVIEW"):
        verdict = "NEEDS_REVIEW"

    severity = str(data.get("severity", "MEDIUM")).strip().upper()
    if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        severity = "MEDIUM"

    agent_source = str(data.get("agent_source", "agy")).strip()[:80] or "agy"
    model = str(data.get("model", "")).strip()[:120]
    recommendations = str(data.get("recommendations", "")).strip()[:4000]

    mitre = clean_str_list(data.get("mitre_techniques"))
    agent_ids = clean_str_list(data.get("target_agent_ids"))
    hashes = clean_str_list(data.get("target_hashes"))
    paths = clean_str_list(data.get("target_paths"))

    inv_id = f"inv_{uuid.uuid4().hex[:12]}"
    ts = datetime.now(WITA).isoformat()
    actor = (str(created_by or "").strip() or str(data.get("created_by") or "").strip() or "external-agent")[:120]

    with closing(db_fn()) as conn, conn:
        conn.execute(
            """INSERT INTO agent_investigations
            (id, ts, title, agent_source, model, verdict, severity, summary, analysis,
             recommendations, mitre_techniques, target_agent_ids, target_hashes, target_paths, created_by)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                inv_id,
                ts,
                title,
                agent_source,
                model,
                verdict,
                severity,
                summary,
                analysis,
                recommendations,
                json.dumps(mitre),
                json.dumps(agent_ids),
                json.dumps(hashes),
                json.dumps(paths),
                actor,
            ),
        )
        conn.execute(
            "DELETE FROM agent_investigations WHERE id IN ("
            "SELECT id FROM agent_investigations ORDER BY ts DESC LIMIT -1 OFFSET ?)",
            (INVESTIGATION_MAX_ROWS,),
        )

    return {
        "id": inv_id,
        "ts": ts,
        "title": title,
        "agent_source": agent_source,
        "model": model,
        "verdict": verdict,
        "severity": severity,
        "summary": summary,
        "analysis": analysis,
        "recommendations": recommendations,
        "mitre_techniques": mitre,
        "target_agent_ids": agent_ids,
        "target_hashes": hashes,
        "target_paths": paths,
        "created_by": actor,
    }


def investigation_list(db_fn, limit=50, verdict=None, severity=None, q=None, agent_source=None):
    try:
        limit = max(1, min(int(limit), 200))
    except (TypeError, ValueError):
        limit = 50

    where = []
    params = []
    if verdict and verdict.upper() != "ALL":
        where.append("verdict = ?")
        params.append(verdict.upper())
    if severity and severity.upper() != "ALL":
        where.append("severity = ?")
        params.append(severity.upper())
    if agent_source and agent_source.lower() != "all":
        where.append("LOWER(agent_source) = ?")
        params.append(agent_source.lower())
    if q:
        like = f"%{q}%"
        where.append(
            "(title LIKE ? OR summary LIKE ? OR analysis LIKE ? OR recommendations LIKE ?"
            " OR agent_source LIKE ? OR model LIKE ? OR mitre_techniques LIKE ?"
            " OR target_agent_ids LIKE ? OR target_hashes LIKE ? OR target_paths LIKE ?)"
        )
        params.extend([like] * 10)

    clause = (" WHERE " + " AND ".join(where)) if where else ""
    try:
        with closing(db_fn()) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM agent_investigations{clause}", params
            ).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM agent_investigations{clause} ORDER BY ts DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        return {"investigations": [investigation_row_to_dict(r) for r in rows], "total": total}
    except Exception as e:
        print(f"investigation list error: {e}", flush=True)
        return {"investigations": [], "total": 0}


def investigation_delete(db_fn, inv_id):
    if not inv_id:
        return False
    try:
        with closing(db_fn()) as conn, conn:
            cur = conn.execute("DELETE FROM agent_investigations WHERE id = ?", (inv_id,))
            return cur.rowcount > 0
    except Exception as e:
        print(f"investigation delete error: {e}", flush=True)
        return False
