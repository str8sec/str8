"""SQLite event store helpers and asynchronous indexer sync queue/replay."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import queue
import time


def event_store_load_recent(db_fn, events_max):
    """Muat event SOAR terbaru dari SQLite ke memory buffer saat startup."""
    try:
        with closing(db_fn()) as conn:
            cur = conn.execute(
                "SELECT * FROM events WHERE source != 'wazuh' ORDER BY ts DESC LIMIT ?",
                (events_max,),
            )
            rows = [dict(r) for r in cur.fetchall()]
            if rows:
                recent = list(reversed(rows))
                print(f"event store: {len(recent)} event dimuat ke ring buffer", flush=True)
                return recent
    except Exception as e:
        print(f"event store load recent error: {e}", flush=True)
    return None


def event_store_insert(
    ev,
    *,
    db_fn,
    event_row_fn,
    stats_cache,
    prune_every,
    prune_fn,
    sync_enabled_fn,
    enqueue_push_fn,
    insert_count,
):
    """Simpan event ke riwayat durable. Return insert_count baru."""
    try:
        with closing(db_fn()) as conn, conn:
            conn.execute(
                """INSERT OR IGNORE INTO events
                (id, ts, agent, agent_id, path, hash, severity, status, ai, url,
                 verdict, rule_id, rule_level, rule_desc, source,
                 size, perm, uname, uid, gname, gid, mtime, inode, md5, sha1,
                 command_line, parent_image, parent_command_line)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                event_row_fn(ev),
            )
        insert_count += 1
        stats_cache["ts"] = 0
        if insert_count % prune_every == 0:
            prune_fn()
        if sync_enabled_fn():
            enqueue_push_fn(dict(ev))
    except Exception as e:
        print(f"event store insert error: {e}", flush=True)
    return insert_count


def event_store_prune(now, *, db_fn, to_utc_iso_fn, wita_tz, retention_days, max_rows):
    """Buang event lebih tua dari retensi, lalu cap jumlah baris (terbaru menang)."""
    cutoff = to_utc_iso_fn((now or datetime.now(wita_tz)) - timedelta(days=retention_days))
    try:
        with closing(db_fn()) as conn, conn:
            conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            conn.execute(
                "DELETE FROM events WHERE id IN ("
                "SELECT id FROM events ORDER BY ts DESC LIMIT -1 OFFSET ?)",
                (max_rows,),
            )
    except Exception as e:
        print(f"event store prune error: {e}", flush=True)


def event_store_query(
    *,
    since=None,
    until=None,
    severity=None,
    agent_id=None,
    q=None,
    limit=1000,
    max_limit=1000,
    db_fn,
    to_utc_iso_fn,
):
    """Ambil event SOAR dalam rentang dengan batas atas aman."""
    where = ["source != 'wazuh'"]
    params = []
    if since:
        where.append("ts >= ?")
        params.append(to_utc_iso_fn(since))
    if until:
        where.append("ts <= ?")
        params.append(to_utc_iso_fn(until))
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
            " OR ai LIKE ? OR rule_desc LIKE ? OR command_line LIKE ?"
            " OR parent_image LIKE ? OR parent_command_line LIKE ?)"
        )
        params.extend([like] * 9)
    safe_limit = max(1, min(int(limit or max_limit), max_limit))
    sql = "SELECT * FROM events WHERE " + " AND ".join(where) + " ORDER BY ts DESC LIMIT ?"
    params.append(safe_limit)
    try:
        with closing(db_fn()) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"event store query error: {e}", flush=True)
        return []


def mark_pending_sync(event_id, db_fn):
    if not event_id:
        return
    try:
        with closing(db_fn()) as conn, conn:
            conn.execute(
                "INSERT OR IGNORE INTO indexer_sync_pending (event_id, enqueued_at) VALUES (?, ?)",
                (str(event_id), datetime.now(timezone.utc).isoformat()),
            )
    except Exception:
        pass


def clear_pending_sync(event_id, db_fn):
    if not event_id:
        return
    try:
        with closing(db_fn()) as conn, conn:
            conn.execute("DELETE FROM indexer_sync_pending WHERE event_id = ?", (str(event_id),))
    except Exception:
        pass


def replay_pending_sync(limit, *, db_fn, push_event_fn, clear_fn):
    try:
        with closing(db_fn()) as conn:
            rows = conn.execute(
                """SELECT e.* FROM events e
                   INNER JOIN indexer_sync_pending p ON p.event_id = e.id
                   ORDER BY p.enqueued_at ASC LIMIT ?""",
                (limit,),
            ).fetchall()
        for r in rows:
            ev = dict(r)
            if push_event_fn(ev):
                clear_fn(ev.get("id"))
            else:
                return False
        return True
    except Exception:
        return False


def indexer_push_worker(push_queue, *, push_event_fn, clear_fn, replay_fn):
    backoff = 1
    while True:
        try:
            ev = push_queue.get(timeout=30)
        except queue.Empty:
            replay_fn(limit=50)
            continue
        try:
            ok = push_event_fn(ev)
            if ok:
                clear_fn(ev.get("id"))
                backoff = 1
                replay_fn(limit=50)
            else:
                time.sleep(backoff)
                backoff = min(backoff * 2, 30)
        except Exception as e:
            print(f"indexer worker error: {e}", flush=True)
        finally:
            push_queue.task_done()


def enqueue_indexer_push(ev, *, mark_fn, start_worker_fn, push_queue):
    mark_fn(ev.get("id"))
    start_worker_fn()
    try:
        push_queue.put_nowait(ev)
    except queue.Full:
        print("indexer push queue penuh, ID tetap tersimpan di indexer_sync_pending", flush=True)
