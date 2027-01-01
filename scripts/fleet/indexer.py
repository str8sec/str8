"""OpenSearch / soar-indexer-rs query, sync, MITRE hits, and event history aggregation."""

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
import re
import urllib.parse
import urllib.request
import uuid

from . import soc_ops as _fleet_soc

WITA = timezone(timedelta(hours=8))

INDEXER_Q_FIELDS = (
    "syscheck.path",
    "data.path",
    "data.sha256_after",
    "data.sha256",
    "data.url",
    "data.win.eventdata.commandLine",
    "agent.name",
    "rule.description",
)

RULE_MITRE_FALLBACK = {
    "100002": ["T1566.002"],
    "100004": ["T1486"],
    "100005": ["T1036.007"],
    "110001": ["T1059.001"],
    "110002": ["T1059.001"],
    "110003": ["T1059.001", "T1059.006"],
    "110004": ["T1059", "T1218"],
    "110005": ["T1036"],
    "110006": ["T1566", "T1204"],
    "110007": ["T1218.010", "T1218.011"],
    "110008": ["T1059"],
    "110033": ["T1105", "T1140"],
    "110035": ["T1197", "T1105"],
    "110037": ["T1218.005"],
    "110039": ["T1490"],
    "110041": ["T1547.001"],
    "110043": ["T1053.005"],
    "110051": ["T1059.004", "T1105"],
    "110052": ["T1059", "T1059.006"],
    "110053": ["T1059.004", "T1027"],
    "110054": ["T1053.003"],
    "110055": ["T1105"],
}


def wazuh_enabled():
    raw = os.environ.get("WAZUH_ENABLED", "true").strip().lower()
    return raw not in ("0", "false", "no", "off")


def is_loopback_http(url):
    try:
        parsed = urllib.parse.urlparse(url or "")
        return parsed.scheme == "http" and (parsed.hostname or "") in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def indexer_auth_headers(user, password):
    if not password:
        return {}
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {auth}"}


def indexer_enabled(indexer_url, indexer_pass):
    return bool(indexer_pass) or ((not wazuh_enabled()) and is_loopback_http(indexer_url))


def soar_indexer_sync_enabled(indexer_url, indexer_pass):
    mode = os.environ.get("SOAR_INDEXER_SYNC", "auto").strip().lower()
    if mode in ("1", "true", "yes", "on"):
        return indexer_enabled(indexer_url, indexer_pass)
    if mode in ("0", "false", "no", "off"):
        return False
    return (not wazuh_enabled()) and indexer_enabled(indexer_url, indexer_pass)


def to_indexer_time(value, to_utc_iso_fn):
    if not value:
        return None
    v = str(value).strip()
    if re.fullmatch(r"\d{10,13}", v):
        return to_utc_iso_fn(v)
    return v


def indexer_severity_clause(severity):
    ranges = []
    for s in {str(x).upper() for x in (severity or [])}:
        if s == "CRITICAL":
            ranges.append({"range": {"rule.level": {"gte": 12}}})
        elif s == "HIGH":
            ranges.append({"range": {"rule.level": {"gte": 7, "lt": 12}}})
        elif s == "MEDIUM":
            ranges.append({"range": {"rule.level": {"gte": 5, "lt": 7}}})
        elif s == "INFO":
            ranges.append({"range": {"rule.level": {"lt": 5}}})
    if not ranges:
        return {"match_none": {}}
    return {"bool": {"should": ranges, "minimum_should_match": 1}}


def indexer_filter_clauses(since, until, agent_id=None, q=None):
    clauses = [
        {
            "range": {
                "@timestamp": {
                    "gte": since or "now-90d",
                    "lte": until or "now",
                }
            }
        }
    ]
    if agent_id:
        clauses.append({"term": {"agent.id": str(agent_id)}})
    for token in q or []:
        t = str(token).strip().replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
        if not t:
            continue
        clauses.append(
            {
                "bool": {
                    "should": [
                        {
                            "wildcard": {
                                field: {
                                    "value": f"*{t}*",
                                    "case_insensitive": True,
                                }
                            }
                        }
                        for field in INDEXER_Q_FIELDS
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    return clauses


def indexer_search_body(
    since, until, size, search_max, severity=None, agent_id=None, q=None, search_after=None
):
    must = [indexer_severity_clause(severity)] if severity else []
    body = {
        "size": max(1, min(size, search_max)),
        "track_total_hits": True,
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {
            "bool": {
                "filter": indexer_filter_clauses(since, until, agent_id, q),
                "must": must,
            }
        },
        "_source": [
            "@timestamp",
            "timestamp",
            "rule",
            "agent",
            "syscheck",
            "data",
            "location",
        ],
    }
    if isinstance(search_after, (list, tuple)) and search_after:
        body["search_after"] = list(search_after)
    return body


def indexer_stats_body(since, until, agent_id=None, q=None):
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {
            "bool": {"filter": indexer_filter_clauses(since, until, agent_id, q)}
        },
        "aggs": {
            "severity": {
                "filters": {
                    "filters": {
                        "CRITICAL": {"range": {"rule.level": {"gte": 12}}},
                        "HIGH": {"range": {"rule.level": {"gte": 7, "lt": 12}}},
                        "MEDIUM": {"range": {"rule.level": {"gte": 5, "lt": 7}}},
                        "INFO": {"range": {"rule.level": {"lt": 5}}},
                    }
                }
            },
            "daily": {
                "date_histogram": {
                    "field": "@timestamp",
                    "calendar_interval": "day",
                    "time_zone": "+08:00",
                    "format": "yyyy-MM-dd",
                    "min_doc_count": 1,
                }
            },
            "top_agents": {"terms": {"field": "agent.name", "size": 5}},
            "top_paths": {"terms": {"field": "syscheck.path", "size": 5}},
        },
    }


def indexer_post(indexer_url, indexer_index, user, password, ssl_ctx, body):
    req = urllib.request.Request(
        f"{indexer_url}/{indexer_index}/_search",
        data=json.dumps(body).encode(),
        method="POST",
        headers={
            **indexer_auth_headers(user, password),
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=15, context=ssl_ctx) as r:
        return json.load(r)


def indexer_search_full(post_fn, search_max, since, until, size, severity=None, agent_id=None, q=None):
    try:
        target = max(1, int(size or search_max))
        collected = []
        cursor = None
        total_matched = 0
        while len(collected) < target:
            batch_size = min(search_max, target - len(collected))
            resp = post_fn(
                indexer_search_body(
                    since,
                    until,
                    batch_size,
                    search_max,
                    severity,
                    agent_id,
                    q,
                    search_after=cursor,
                )
            )
            hits_obj = resp.get("hits", {})
            if cursor is None:
                raw_total = hits_obj.get("total", 0)
                if isinstance(raw_total, dict):
                    raw_total = raw_total.get("value", 0)
                total_matched = int(raw_total or 0)
            batch_hits = hits_obj.get("hits", [])
            if not batch_hits:
                break
            collected.extend(batch_hits)
            if len(batch_hits) < batch_size:
                break
            next_cursor = batch_hits[-1].get("sort")
            if not isinstance(next_cursor, list) or not next_cursor:
                break
            cursor = next_cursor
        return collected, True, total_matched
    except Exception as e:
        print(f"indexer search error: {e}", flush=True)
        return [], False, None


def indexer_stats(post_fn, since, until, agent_id=None, q=None):
    try:
        aggs = post_fn(indexer_stats_body(since, until, agent_id, q)).get("aggregations", {})
        sev = aggs.get("severity", {}).get("buckets", {})
        severity = {
            name: int(sev.get(name, {}).get("doc_count", 0))
            for name in ("CRITICAL", "HIGH", "MEDIUM", "INFO")
        }
        severity["UNVERIFIED"] = 0
        daily = [
            {
                "date": (b.get("key_as_string") or "")[:10],
                "count": int(b.get("doc_count", 0)),
            }
            for b in aggs.get("daily", {}).get("buckets", [])
            if b.get("key_as_string")
        ]
        top_agents = [
            {"key": b.get("key"), "count": int(b.get("doc_count", 0))}
            for b in aggs.get("top_agents", {}).get("buckets", [])
        ]
        top_paths = [
            {"key": b.get("key"), "count": int(b.get("doc_count", 0))}
            for b in aggs.get("top_paths", {}).get("buckets", [])
        ]
        return {
            "severity": severity,
            "daily": daily,
            "top_agents": top_agents,
            "top_paths": top_paths,
        }, True
    except Exception as e:
        print(f"indexer stats error: {e}", flush=True)
        return None, False


def _pick_chain_attr(data, *keys):
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    ed = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    pc = data.get("process_chain") if isinstance(data.get("process_chain"), dict) else {}
    for src in (ed, pc, data):
        for k in keys:
            val = src.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def indexer_map(hit, to_utc_iso_fn):
    s = hit.get("_source", {}) or {}
    rule = s.get("rule", {}) or {}
    agent = s.get("agent", {}) or {}
    syscheck = s.get("syscheck", {}) or {}
    data = s.get("data", {}) or {}
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0
    severity = (
        "CRITICAL"
        if level >= 12
        else "HIGH"
        if level >= 7
        else "MEDIUM"
        if level >= 5
        else "INFO"
    )
    h = (
        syscheck.get("sha256_after")
        or syscheck.get("sha256_before")
        or data.get("sha256_after")
        or data.get("sha256")
        or syscheck.get("md5_after")
        or data.get("md5")
        or ""
    )
    return {
        "id": str(hit.get("_id") or uuid.uuid4().hex),
        "ts": to_utc_iso_fn(s.get("@timestamp") or s.get("timestamp") or ""),
        "agent": agent.get("name", "-"),
        "agent_id": str(agent.get("id", "-")),
        "path": syscheck.get("path") or data.get("path") or "-",
        "hash": h,
        "severity": severity,
        "status": syscheck.get("event") or rule.get("description", "-"),
        "ai": "",
        "url": data.get("url", ""),
        "verdict": "",
        "rule_id": str(rule.get("id", "")),
        "rule_level": level,
        "rule_desc": rule.get("description", ""),
        "source": "wazuh",
        "size": syscheck.get("size_after") or syscheck.get("size_before") or data.get("size") or "",
        "perm": syscheck.get("perm_after") or syscheck.get("perm_before") or data.get("perm") or "",
        "uname": syscheck.get("uname_after") or syscheck.get("uname_before") or data.get("uname") or "",
        "uid": str(syscheck.get("uid_after") if syscheck.get("uid_after") is not None else syscheck.get("uid_before") or data.get("uid") or ""),
        "gname": syscheck.get("gname_after") or syscheck.get("gname_before") or data.get("gname") or "",
        "gid": str(syscheck.get("gid_after") if syscheck.get("gid_after") is not None else syscheck.get("gid_before") or data.get("gid") or ""),
        "mtime": to_utc_iso_fn(syscheck.get("mtime_after") or syscheck.get("mtime_before") or data.get("mtime") or ""),
        "inode": str(syscheck.get("inode_after") if syscheck.get("inode_after") is not None else syscheck.get("inode_before") or data.get("inode") or ""),
        "md5": syscheck.get("md5_after") or syscheck.get("md5_before") or data.get("md5") or "",
        "sha1": syscheck.get("sha1_after") or syscheck.get("sha1_before") or data.get("sha1") or "",
        "command_line": _pick_chain_attr(data, "commandLine", "command_line"),
        "parent_image": _pick_chain_attr(data, "parentImage", "parent_image"),
        "parent_command_line": _pick_chain_attr(data, "parentCommandLine", "parent_command_line"),
    }


def ts_epoch(value):
    v = str(value or "").strip()
    if not v:
        return None
    try:
        if re.fullmatch(r"\d{10,13}", v):
            n = int(v)
            return n / 1000 if n > 10**12 else float(n)
        s = v.replace("Z", "+00:00")
        m = re.search(r"([+-]\d{2})(\d{2})$", s)
        if m and ":" not in s[-6:]:
            s = s[:-5] + m.group(1) + ":" + m.group(2)
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def event_to_indexer_doc(ev, to_utc_iso_fn):
    sev = str(ev.get("severity") or "INFO").upper()
    sev_level_map = {"CRITICAL": 12, "HIGH": 8, "MEDIUM": 5, "INFO": 3}
    raw_level = ev.get("rule_level")
    try:
        level = int(raw_level) if raw_level not in (None, "") else sev_level_map.get(sev, 3)
    except (TypeError, ValueError):
        level = sev_level_map.get(sev, 3)
    ts_iso = to_utc_iso_fn(ev.get("ts") or "") or datetime.now(timezone.utc).isoformat()
    path = str(ev.get("path") or "-")
    file_hash = str(ev.get("hash") or "")
    url = str(ev.get("url") or "")
    rule_id = str(ev.get("rule_id") or "")
    rule_desc = str(ev.get("rule_desc") or ev.get("status") or "SOAR alert")

    mitre_set = set(RULE_MITRE_FALLBACK.get(rule_id, []))
    for tid in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", f"{rule_desc} {ev.get('ai') or ''}".upper()):
        mitre_set.add(tid)

    syscheck = {}
    if path and path != "-":
        syscheck["path"] = path
    if file_hash:
        syscheck["sha256_after"] = file_hash
    if ev.get("status"):
        syscheck["event"] = str(ev["status"])
    for src_k, dst_k in (
        ("size", "size_after"),
        ("perm", "perm_after"),
        ("uname", "uname_after"),
        ("uid", "uid_after"),
        ("gname", "gname_after"),
        ("gid", "gid_after"),
        ("mtime", "mtime_after"),
        ("inode", "inode_after"),
        ("md5", "md5_after"),
        ("sha1", "sha1_after"),
    ):
        val = ev.get(src_k)
        if val not in (None, ""):
            syscheck[dst_k] = str(val)

    data_obj = {}
    if path and path != "-":
        data_obj["path"] = path
    if file_hash:
        data_obj["sha256_after"] = file_hash
    if url:
        data_obj["url"] = url
    cmd_line = str(ev.get("command_line") or "").strip()
    parent_img = str(ev.get("parent_image") or "").strip()
    parent_cmd = str(ev.get("parent_command_line") or "").strip()
    if cmd_line or parent_img or parent_cmd:
        eventdata = {}
        if path and path != "-":
            eventdata["image"] = path
        if cmd_line:
            eventdata["commandLine"] = cmd_line
        if parent_img:
            eventdata["parentImage"] = parent_img
        if parent_cmd:
            eventdata["parentCommandLine"] = parent_cmd
        data_obj["win"] = {"eventdata": eventdata}

    return {
        "@timestamp": ts_iso,
        "timestamp": ts_iso,
        "rule": {
            "id": rule_id,
            "level": level,
            "description": rule_desc,
            "mitre": {"id": sorted(mitre_set)},
        },
        "agent": {
            "id": str(ev.get("agent_id") or "-"),
            "name": str(ev.get("agent") or "-"),
        },
        "syscheck": syscheck,
        "data": data_obj,
        "location": "soar-pipeline",
    }


def indexer_push_event(ev, indexer_url, user, password, ssl_ctx, enabled_fn, doc_fn):
    if not enabled_fn():
        return False
    doc = doc_fn(ev)
    day = str(doc["@timestamp"])[:10].replace("-", ".") or datetime.now(timezone.utc).strftime("%Y.%m.%d")
    doc_id = urllib.parse.quote(str(ev.get("id") or uuid.uuid4().hex), safe="-_")
    idx_name = f"wazuh-alerts-4.x-{day}"
    req = urllib.request.Request(
        f"{indexer_url}/{idx_name}/_doc/{doc_id}",
        data=json.dumps(doc).encode(),
        method="PUT",
        headers={
            **indexer_auth_headers(user, password),
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5, context=ssl_ctx) as r:
            return 200 <= r.status < 300
    except Exception as e:
        print(f"indexer push error: {e}", flush=True)
        return False


def build_mitre_hits(
    db_fn,
    indexer_url,
    user,
    password,
    ssl_ctx,
    enabled_fn,
    to_utc_iso_fn,
    doc_fn,
    since=None,
    until=None,
    agent_id=None,
    limit=50,
):
    try:
        lim = max(1, min(int(limit or 50), 200))
    except (TypeError, ValueError):
        lim = 50
    since_iso = to_indexer_time(since, to_utc_iso_fn)
    until_iso = to_indexer_time(until, to_utc_iso_fn)

    if enabled_fn():
        qs_params = {"limit": str(lim)}
        if since_iso:
            qs_params["since"] = since_iso
        if until_iso:
            qs_params["until"] = until_iso
        if agent_id:
            qs_params["agent_id"] = agent_id
        q_str = urllib.parse.urlencode(qs_params)
        req = urllib.request.Request(
            f"{indexer_url}/api/mitre/hits?{q_str}",
            method="GET",
            headers=indexer_auth_headers(user, password),
        )
        try:
            with urllib.request.urlopen(req, timeout=5, context=ssl_ctx) as r:
                if r.status == 200:
                    data = json.load(r)
                    data["source"] = "soar-indexer"
                    return data
        except Exception:
            pass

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
    sql = "SELECT * FROM events WHERE " + " AND ".join(where) + " ORDER BY ts DESC"

    counts = {}
    max_level = {}
    last_seen = {}
    rule_ids = {}
    total_events = 0
    try:
        with closing(db_fn()) as conn:
            cur = conn.execute(sql, params)
            while True:
                batch = cur.fetchmany(2000)
                if not batch:
                    break
                for row in batch:
                    ev = dict(row)
                    doc = doc_fn(ev)
                    tids = doc["rule"]["mitre"]["id"]
                    if not tids:
                        continue
                    total_events += 1
                    lvl = int(doc["rule"]["level"] or 0)
                    rid = str(ev.get("rule_id") or "")
                    ts_val = str(ev.get("ts") or "")
                    for tid in tids:
                        counts[tid] = counts.get(tid, 0) + 1
                        max_level[tid] = max(max_level.get(tid, 0), lvl)
                        if tid not in last_seen or ts_val > last_seen[tid]:
                            last_seen[tid] = ts_val
                        if rid:
                            rule_ids.setdefault(tid, set()).add(rid)
    except Exception as e:
        print(f"mitre fallback query error: {e}", flush=True)

    techniques = [
        {
            "technique_id": tid,
            "count": cnt,
            "max_level": max_level.get(tid, 0),
            "last_seen": last_seen.get(tid, ""),
            "rule_ids": sorted(rule_ids.get(tid, set())),
        }
        for tid, cnt in counts.items()
    ]
    techniques.sort(key=lambda x: (-x["count"], x["technique_id"]))
    return {
        "source": "sqlite-fallback",
        "total_events": total_events,
        "techniques": techniques[:lim],
    }


def partition_wazuh_dedup(soar_rows, wazuh_rows, dedup=True):
    if not dedup:
        return list(wazuh_rows), []
    soar_ids = {str(e["id"]) for e in soar_rows if e.get("id")}
    hashes = set()
    path_times = {}
    for e in soar_rows:
        aid = e.get("agent_id")
        if e.get("hash"):
            hashes.add((aid, str(e["hash"]).lower()))
        p = e.get("path")
        if p and p not in ("", "-"):
            t = ts_epoch(e.get("ts"))
            if t is not None:
                path_times.setdefault((aid, p), []).append(t)
    kept = []
    mirrored = []
    for e in wazuh_rows:
        if e.get("id") and str(e["id"]) in soar_ids:
            mirrored.append(e)
            continue
        if e.get("hash") and (e.get("agent_id"), str(e["hash"]).lower()) in hashes:
            mirrored.append(e)
            continue
        p = e.get("path")
        if p and p not in ("", "-"):
            t = ts_epoch(e.get("ts"))
            near = path_times.get((e.get("agent_id"), p), [])
            if t is not None and any(abs(t - s) <= 3600 for s in near):
                mirrored.append(e)
                continue
        kept.append(e)
    return kept, mirrored


def merge_history(soar_rows, wazuh_rows, dedup=True):
    kept, _ = partition_wazuh_dedup(soar_rows, wazuh_rows, dedup=dedup)
    return list(soar_rows) + kept


def subtract_stats(base_stats, dup_stats):
    if not dup_stats:
        return base_stats
    severity = {
        k: max(0, int(base_stats.get("severity", {}).get(k, 0)) - int(dup_stats.get("severity", {}).get(k, 0)))
        for k in ("CRITICAL", "HIGH", "MEDIUM", "UNVERIFIED", "INFO")
    }
    dup_daily = {d["date"]: int(d["count"]) for d in dup_stats.get("daily") or []}
    daily = []
    for d in base_stats.get("daily") or []:
        rem = max(0, int(d["count"]) - dup_daily.get(d["date"], 0))
        if rem > 0:
            daily.append({"date": d["date"], "count": rem})
    dup_agents = {a["key"]: int(a["count"]) for a in dup_stats.get("top_agents") or []}
    top_agents = []
    for a in base_stats.get("top_agents") or []:
        rem = max(0, int(a["count"]) - dup_agents.get(a["key"], 0))
        if rem > 0:
            top_agents.append({"key": a["key"], "count": rem})
    dup_paths = {p["key"]: int(p["count"]) for p in dup_stats.get("top_paths") or []}
    top_paths = []
    for p in base_stats.get("top_paths") or []:
        rem = max(0, int(p["count"]) - dup_paths.get(p["key"], 0))
        if rem > 0:
            top_paths.append({"key": p["key"], "count": rem})
    return {
        "severity": severity,
        "daily": daily,
        "top_agents": top_agents,
        "top_paths": top_paths,
    }


def merge_stats(*stats_items):
    severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "UNVERIFIED": 0, "INFO": 0}
    daily = {}
    agents = {}
    paths = {}
    for stats in stats_items:
        if not stats:
            continue
        for k, v in (stats.get("severity") or {}).items():
            if k in severity:
                severity[k] += int(v or 0)
        for d in stats.get("daily") or []:
            key = d.get("date")
            if key:
                daily[key] = daily.get(key, 0) + int(d.get("count") or 0)
        for a in stats.get("top_agents") or []:
            key = a.get("key") or "-"
            agents[key] = agents.get(key, 0) + int(a.get("count") or 0)
        for p in stats.get("top_paths") or []:
            key = p.get("key")
            if key and key != "-":
                paths[key] = paths.get(key, 0) + int(p.get("count") or 0)

    def top(counts):
        pairs = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:5]
        return [{"key": k, "count": n} for k, n in pairs]

    return {
        "severity": severity,
        "daily": [{"date": k, "count": daily[k]} for k in sorted(daily)],
        "top_agents": top(agents),
        "top_paths": top(paths),
    }


def wita_day(value):
    t = ts_epoch(value)
    if t is None:
        return str(value or "")[:10]
    return datetime.fromtimestamp(t, tz=WITA).date().isoformat()


def history_stats(events):
    severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "UNVERIFIED": 0, "INFO": 0}
    daily = {}
    agents = {}
    paths = {}
    for e in events:
        s = (e.get("severity") or "INFO").upper()
        severity[s if s in severity else "INFO"] += 1
        day = wita_day(e.get("ts"))
        if day:
            daily[day] = daily.get(day, 0) + 1
        name = e.get("agent") or "-"
        agents[name] = agents.get(name, 0) + 1
        p = e.get("path")
        if p and p != "-":
            paths[p] = paths.get(p, 0) + 1

    def top(counts):
        pairs = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:5]
        return [{"key": k, "count": n} for k, n in pairs]

    return {
        "severity": severity,
        "daily": [{"date": k, "count": daily[k]} for k in sorted(daily)],
        "top_agents": top(agents),
        "top_paths": top(paths),
    }


def parse_csv(value):
    return [v.strip().upper() for v in (value or "").split(",") if v.strip()]


def build_event_history(
    db_fn,
    event_store_query_fn,
    enabled_fn,
    indexer_stats_fn,
    indexer_search_full_fn,
    indexer_search_fn,
    indexer_map_fn,
    to_utc_iso_fn,
    default_limit,
    max_limit,
    search_max,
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
    import time

    started = time.time()
    try:
        limit = int(limit) if limit else default_limit
    except (TypeError, ValueError):
        limit = default_limit
    limit = max(1, min(limit, max_limit))
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0
    source = source if source in ("all", "soar", "wazuh") else "all"

    soar_rows = []
    if source in ("all", "soar"):
        soar_rows = event_store_query_fn(since, until, None, agent_id, q)
    soar_stats = history_stats(soar_rows)

    wazuh_rows = []
    wazuh_stats = None
    indexer_ok = None
    indexer_matched = None
    raw_hits_count = 0
    if source in ("all", "wazuh") and enabled_fn():
        needed_wazuh = min(max(search_max, offset + limit), 20_000)
        wazuh_stats, stats_ok = indexer_stats_fn(
            to_indexer_time(since, to_utc_iso_fn),
            to_indexer_time(until, to_utc_iso_fn),
            agent_id,
            q,
        )
        hits, indexer_ok, indexer_matched = indexer_search_full_fn(
            to_indexer_time(since, to_utc_iso_fn),
            to_indexer_time(until, to_utc_iso_fn),
            needed_wazuh,
            severity,
            agent_id,
            q,
        )
        raw_hits_count = len(hits)
        wazuh_rows = [indexer_map_fn(h) for h in hits]
        if agent_id:
            wazuh_rows = [e for e in wazuh_rows if e.get("agent_id") == str(agent_id)]
        tokens = [t.lower() for t in (q or [])]
        if tokens:
            wazuh_rows = [
                e
                for e in wazuh_rows
                if all(
                    t
                    in " ".join(
                        str(e.get(k, ""))
                        for k in ("path", "hash", "url", "agent", "rule_desc")
                    ).lower()
                    for t in tokens
                )
            ]
        if severity:
            sev_set = {s.upper() for s in severity}
            wazuh_rows = [
                e
                for e in wazuh_rows
                if (e.get("severity") or "INFO").upper() in sev_set
            ]
        if not stats_ok:
            fallback_hits, _ = indexer_search_fn(
                to_indexer_time(since, to_utc_iso_fn),
                to_indexer_time(until, to_utc_iso_fn),
                search_max,
                None,
                agent_id,
                q,
            )
            wazuh_stats = history_stats([indexer_map_fn(h) for h in fallback_hits])

    kept_wazuh, mirrored_wazuh = partition_wazuh_dedup(soar_rows, wazuh_rows, dedup)
    merged_all = list(soar_rows) + kept_wazuh
    merged_all.sort(key=lambda e: e.get("ts") or "", reverse=True)

    if dedup and not severity and (indexer_matched is None or indexer_matched <= len(wazuh_rows)):
        stats = history_stats(merged_all)
    else:
        combined = merge_stats(soar_stats, wazuh_stats)
        stats = subtract_stats(combined, history_stats(mirrored_wazuh)) if (dedup and mirrored_wazuh) else combined

    if severity:
        sev_set = {s.upper() for s in severity}
        filtered = [
            e for e in merged_all if (e.get("severity") or "INFO").upper() in sev_set
        ]
    else:
        filtered = merged_all

    norm_triage = str(triage or "").strip().lower()
    if norm_triage and norm_triage != "all" and norm_triage in _fleet_soc.TRIAGE_STATUSES:
        enriched_all = _fleet_soc.enrich_events_with_triage(db_fn, filtered)
        filtered = [e for e in enriched_all if e.get("triage_status") == norm_triage]
        page_events = filtered[offset : offset + limit]
    else:
        page_events = _fleet_soc.enrich_events_with_triage(db_fn, filtered[offset : offset + limit])
    unfetched_wazuh = 0
    if (
        source in ("all", "wazuh")
        and indexer_matched is not None
        and not (norm_triage and norm_triage != "all")
        and raw_hits_count > 0
        and raw_hits_count < 20_000
        and indexer_matched > raw_hits_count
    ):
        unfetched_wazuh = max(0, int(indexer_matched) - raw_hits_count)
    max_reachable = (
        max(len(filtered), max(0, len(soar_rows) - len(mirrored_wazuh)) + 20_000)
        if source == "all"
        else 20_000
    )
    reported_total = (
        min(len(filtered) + unfetched_wazuh, max_reachable)
        if unfetched_wazuh > 0
        else len(filtered)
    )
    return {
        "events": page_events,
        "total": reported_total,
        "limit": limit,
        "offset": offset,
        "took_ms": int((time.time() - started) * 1000),
        "indexer_ok": indexer_ok,
        "indexer_matched": indexer_matched,
        "sources": {
            "soar": sum(1 for e in filtered if e.get("source") != "wazuh"),
            "wazuh": sum(1 for e in filtered if e.get("source") == "wazuh"),
        },
        "stats": stats,
    }
