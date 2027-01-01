"""HTTP GET/POST route handlers for fleet-monitor, grouped by functional domain."""

from contextlib import closing
from datetime import datetime
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from . import enrollment as _fleet_enroll
from . import ingest as _fleet_ingest
from . import locks as _fleet_locks
from . import metrics as _fleet_metrics
from . import notifications as _fleet_notif
from . import scan_enrichment as _fleet_scan
from . import security as _fleet_sec
from . import soc_ops as _fleet_soc

_ENROLL_REQUEST_LIMITER = _fleet_sec.SlidingWindowLimiter(max_attempts=10, window_secs=900.0)
_ENROLL_STATUS_FAIL_LIMITER = _fleet_sec.SlidingWindowLimiter(max_attempts=20, window_secs=900.0)


def _qs_one(qs, key, default=""):
    return (qs.get(key, [default])[0] or "").strip()


def _env_int_limit(name, default, low=1, high=1000):
    raw = os.environ.get(name, "").strip()
    if raw:
        try:
            return max(low, min(high, int(raw)))
        except ValueError:
            pass
    return default


def _extract_sinkhole_domain(target):
    raw = str(target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/")[0].split("?")[0].split("#")[0].split("@")[-1].split(":")[0]
    return host.strip().lower().rstrip(".")


def _enroll_error(h, fmt, status_code, message):
    if fmt == "text":
        h._plain_kv(status_code, [("error", message)])
    else:
        h._json(status_code, {"error": message})


def handle_get(h, parsed, fm):
    cfg = fm._cfg()
    path = parsed.path

    if path == "/":
        body = fm.HTML.encode("utf-8")
        h.send_response(200)
        h.send_header("Content-Type", "text/html; charset=utf-8")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
        return
    if path == "/healthz":
        h._json(200, {"status": "ok"})
        return
    if path == "/metrics":
        public_loopback = (
            os.environ.get("FLEET_METRICS_PUBLIC", "").strip().lower() in ("1", "true", "yes")
            and h.client_address[0] in ("127.0.0.1", "::1")
        )
        if not public_loopback:
            ok, _ = h._require_command_or_scope("read:fleet")
            if not ok:
                return
        body = _fleet_metrics.render_prometheus_metrics(fm).encode("utf-8")
        h.send_response(200)
        h.send_header("Content-Type", _fleet_metrics.PROMETHEUS_CONTENT_TYPE)
        h.send_header("Cache-Control", "no-store")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
        return
    if path == "/api/fleet":
        ok, _ = h._require_command_or_scope("read:fleet")
        if ok:
            h._json(200, fm.build_fleet(cfg))
        return
    if path == "/api/events":
        ok, _ = h._require_command_or_scope("read:intel")
        if not ok:
            return
        with _fleet_locks.EVENTS_LOCK:
            ev_copy = list(reversed(fm.EVENTS))
        h._json(200, {"events": _fleet_soc.enrich_events_with_triage(fm._db, ev_copy)})
        return
    if path == "/api/events/history":
        ok, _ = h._require_command_or_scope("read:intel")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        h._json(
            200,
            fm.build_event_history(
                since=_qs_one(qs, "since") or None,
                until=_qs_one(qs, "until") or None,
                limit=_qs_one(qs, "limit", str(fm.HISTORY_DEFAULT_LIMIT)) or None,
                offset=_qs_one(qs, "offset", "0") or 0,
                severity=fm._parse_csv(_qs_one(qs, "severity")) or None,
                agent_id=_qs_one(qs, "agent_id") or None,
                q=[t for t in qs.get("q", []) if t.strip()] or None,
                source=(_qs_one(qs, "source", "all") or "all").lower(),
                dedup=(_qs_one(qs, "dedup", "true").lower() not in ("0", "false", "no")),
                triage=_qs_one(qs, "triage").lower() or None,
            ),
        )
        return
    if path == "/api/mitre/hits":
        ok, _ = h._require_command_or_scope("read:intel")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            lim = int(_qs_one(qs, "limit", "50") or 50)
        except (TypeError, ValueError):
            lim = 50
        h._json(
            200,
            fm.build_mitre_hits(
                since=_qs_one(qs, "since") or None,
                until=_qs_one(qs, "until") or None,
                agent_id=_qs_one(qs, "agent_id") or None,
                limit=lim,
            ),
        )
        return
    if path == "/api/metrics":
        ok, _ = h._require_command_or_scope("read:fleet")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        aid = (qs.get("agent_id", [""])[0] or "").strip()
        with _fleet_locks.METRICS_LOCK:
            pts = list(fm.METRICS.get(aid, []))
        h._json(200, {"agent_id": aid, "points": pts})
        return
    if path == "/api/scan-results":
        ok, _ = h._require_command_or_scope("read:fleet")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        aid = (qs.get("agent_id", [""])[0] or "").strip()
        with _fleet_locks.SCAN_LOCK:
            if aid:
                scan_data = fm.SCAN_RESULTS.get(aid)
                if scan_data is None:
                    loaded_scan = fm._scan_store_get(aid)
                    if loaded_scan is not None:
                        if loaded_scan.get("analysis_status") == "running":
                            loaded_scan["analysis_status"] = "error"
                        fm.SCAN_RESULTS[aid] = loaded_scan
                        fm._SCAN_GENERATIONS[aid] = max(
                            int(fm._SCAN_GENERATIONS.get(aid, 0) or 0),
                            int(loaded_scan.get("scan_gen") or 0),
                        )
                        scan_data = loaded_scan
                h._json(200, {"agent_id": aid, "scan": scan_data})
            else:
                scans = {
                    k: {kk: vv for kk, vv in v.items() if kk != "files"}
                    for k, v in fm.SCAN_RESULTS.items()
                }
                h._json(200, {"scans": scans, "history": list(fm.SCAN_HISTORY[-20:])})
        return
    if path == "/api/commands":
        qs = urllib.parse.parse_qs(parsed.query)
        aid = (qs.get("agent_id", [""])[0] or "").strip()
        if not fm._valid_agent_id(aid):
            h._json(400, {"error": "invalid agent_id"})
            return
        with _fleet_locks.STATE_LOCK:
            expected_token = fm.FLEET_AGENT_POLL_TOKENS.get(aid, "")
        if not expected_token:
            h._json(403, {"error": "agent not enrolled"})
            return
        if not fm._bearer_matches(h.headers, str(expected_token)):
            h._unauthorized()
            return
        with _fleet_locks.COMMANDS_LOCK:
            pop_epoch = time.time()
            cmds = fm.COMMANDS.pop(aid, [])
        if cmds:
            _fleet_soc.mark_commands_delivered(fm._db, aid, cmds, snapshot_epoch=pop_epoch)
        h._json(200, {"commands": cmds})
        return
    if path == "/api/commands/history":
        ok, _ = h._require_command_or_scope("read:fleet")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        h._json(
            200,
            _fleet_soc.list_command_history(
                fm._db,
                agent_id=(qs.get("agent_id", [""])[0] or "").strip() or None,
                status=(qs.get("status", [""])[0] or "").strip() or None,
                action=(qs.get("action", [""])[0] or "").strip().lower() or None,
                limit=(qs.get("limit", ["100"])[0] or "100").strip(),
            ),
        )
        return
    if path == "/api/quarantine":
        ok, _ = h._require_command_or_scope("read:fleet")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        aid = (qs.get("agent_id", [""])[0] or "").strip() or None
        limit_val = (qs.get("limit", ["200"])[0] or "200").strip()
        res = _fleet_soc.list_quarantined_files(fm._db, agent_id=aid, limit=limit_val)
        name_map = {}
        with _fleet_locks.STATE_LOCK:
            for hb_id, hb in fm.HEARTBEATS.items():
                if isinstance(hb, dict) and hb.get("name"):
                    name_map[str(hb_id)] = str(hb["name"])
        for f in res.get("files", []):
            f["agent_name"] = name_map.get(str(f.get("agent_id") or ""), "")
        h._json(200, res)
        return
    if path == "/api/audit":
        ok, _ = h._require_command_or_scope("read:fleet")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        verify_flag = (qs.get("verify", ["1"])[0] or "1").lower() not in ("0", "false", "no")
        res = _fleet_soc.query_audit_logs(
            fm._db,
            limit=(qs.get("limit", ["100"])[0] or "100").strip(),
            action=(qs.get("action", [""])[0] or "").strip() or None,
            actor=(qs.get("actor", [""])[0] or "").strip() or None,
            status=(qs.get("status", [""])[0] or "").strip() or None,
            q=(qs.get("q", [""])[0] or "").strip() or None,
            verify=verify_flag,
        )
        h._json(500 if res.get("error") else 200, res)
        return
    if path == "/api/triage":
        ok, _ = h._require_command_or_scope("read:intel")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        h._json(
            200,
            _fleet_soc.list_triage(
                fm._db,
                status=(qs.get("status", [""])[0] or "").strip() or None,
                assignee=(qs.get("assignee", [""])[0] or "").strip() or None,
                limit=(qs.get("limit", ["500"])[0] or "500").strip(),
            ),
        )
        return
    if path == "/api/hitl/decisions":
        ok, _ = h._require_command_or_scope("read:intel")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        inc_all = (qs.get("all", ["0"])[0] or "0").lower() in ("1", "true", "yes")
        limit_val = (qs.get("limit", ["100"])[0] or "100").strip()
        h._json(200, _fleet_soc.fetch_hitl_decisions(include_all=inc_all, limit=limit_val))
        return
    if path == "/api/vt-cache":
        ok, _ = h._require_command_or_scope("read:intel")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        hx = (qs.get("hash", [""])[0] or "").strip().lower()
        now = time.time()
        with _fleet_locks.VT_CACHE_LOCK:
            if hx:
                ent = fm.VT_CACHE.get(hx)
                h._json(
                    200,
                    {
                        "hash": hx,
                        "found": bool(ent),
                        "entry": ent,
                        "age_secs": int(now - ent["stored_at"]) if ent else None,
                    },
                )
            else:
                lookups = fm.VT_CACHE_STATS["lookups"]
                h._json(
                    200,
                    {
                        "size": len(fm.VT_CACHE),
                        "max": fm.VT_CACHE_MAX,
                        "ttl_secs": {
                            "malicious": fm.VT_TTL_MALICIOUS,
                            "clean": fm.VT_TTL_CLEAN,
                            "unknown": fm.VT_TTL_UNKNOWN,
                        },
                        "stats": dict(fm.VT_CACHE_STATS),
                        "hit_rate": round(fm.VT_CACHE_STATS["hits"] / lookups, 4) if lookups else 0.0,
                    },
                )
        return
    if path == "/api/investigations":
        ok, _ = h._require_command_or_scope("read:intel")
        if not ok:
            return
        qs = urllib.parse.parse_qs(parsed.query)
        h._json(
            200,
            fm._investigation_list(
                limit=(qs.get("limit", ["50"])[0] or "50").strip(),
                verdict=(qs.get("verdict", [""])[0] or "").strip() or None,
                severity=(qs.get("severity", [""])[0] or "").strip() or None,
                q=(qs.get("q", [""])[0] or "").strip() or None,
                agent_source=(qs.get("agent_source", [""])[0] or "").strip() or None,
            ),
        )
        return
    if path == "/api/keys":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return
        qs = urllib.parse.parse_qs(parsed.query)
        include_revoked = qs.get("include_revoked", ["0"])[0] in ("1", "true", "yes")
        h._json(200, {"keys": fm._api_key_list(include_revoked=include_revoked)})
        return
    if path == "/api/users":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return
        h._json(200, {"users": fm._user_list(), "cloudflare_sync": fm._cf_sync_status_summary()})
        return
    if path == "/api/users/lookup":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return
        qs = urllib.parse.parse_qs(parsed.query)
        email = qs.get("email", [""])[0].strip()
        username = qs.get("username", [""])[0].strip()
        h._json(200, {"user": fm._user_by_identity(email=email, username=username)})
        return
    if path == "/api/auth/setup":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return
        h._json(200, fm._user_setup_status())
        return
    if path == "/api/auth/mfa/status":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return
        qs = urllib.parse.parse_qs(parsed.query)
        h._json(
            200,
            fm._user_mfa_status(
                username=qs.get("username", [""])[0].strip(),
                email=qs.get("email", [""])[0].strip(),
            ),
        )
        return
    if _get_enroll_and_settings(h, parsed, fm):
        return
    h._json(404, {"error": "not found"})


def _get_enroll_and_settings(h, parsed, fm):
    path = parsed.path
    if path == "/api/enroll/status":
        qs = urllib.parse.parse_qs(parsed.query)
        req_id = qs.get("request_id", [""])[0].strip()
        claim_secret = qs.get("claim_secret", [""])[0].strip()
        fmt = (qs.get("format", [""])[0] or "").strip().lower()
        if not req_id:
            _enroll_error(h, fmt, 400, "request_id is required")
            return True
        client_ip = _fleet_sec.client_ip_from_headers(h.headers, h.client_address[0])
        status_fail_max = _env_int_limit("ENROLL_STATUS_FAIL_RATE_LIMIT", 20)
        if not _ENROLL_STATUS_FAIL_LIMITER.allow(client_ip, max_attempts=status_fail_max):
            _enroll_error(h, fmt, 429, "Too many enrollment status checks; try again later.")
            return True
        data, code, err = fm._enroll_claim_status(req_id, claim_secret=claim_secret)
        if err:
            if code in (403, 404):
                _ENROLL_STATUS_FAIL_LIMITER.record(client_ip)
            _enroll_error(h, fmt, code, err)
            return True
        if fmt == "text":
            h._plain_kv(
                200,
                [
                    ("status", data.get("status", "pending")),
                    ("agent_id", data.get("agent_id") or ""),
                    ("agent_name", data.get("agent_name") or ""),
                    ("poll_token", data.get("poll_token") or ""),
                ],
            )
            return True
        h._json(200, data)
        return True
    if path == "/api/enroll/requests":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return True
        qs = urllib.parse.parse_qs(parsed.query)
        status_filter = qs.get("status", [""])[0].strip() or None
        h._json(200, {"requests": fm._enroll_requests_list(status_filter)})
        return True
    if path in (
        "/api/enroll/script/linux",
        "/api/enroll/script/windows",
        "/api/enroll/script/macos",
        "/api/update/script/linux",
        "/api/update/script/windows",
        "/api/update/script/macos",
    ):
        remote_ip = h.client_address[0] if getattr(h, "client_address", None) else ""
        origin = _fleet_sec.sanitize_public_origin(
            raw_host=h.headers.get("Host", ""),
            x_forwarded_host=h.headers.get("X-Forwarded-Host", ""),
            x_proto=h.headers.get("X-Forwarded-Proto", ""),
            remote_ip=remote_ip,
        )
        qs = urllib.parse.parse_qs(parsed.query)
        action = (qs.get("action", [""])[0].strip() or qs.get("mode", [""])[0].strip()).lower()
        is_update = action == "update" or path.startswith("/api/update/script")
        if is_update:
            script_map = {
                "linux": fm._generate_linux_update_script,
                "windows": fm._generate_windows_update_script,
                "macos": fm._generate_macos_update_script,
            }
        else:
            script_map = {
                "linux": fm._generate_linux_installer_script,
                "windows": fm._generate_windows_installer_script,
                "macos": fm._generate_macos_installer_script,
            }
        target_os = path.rsplit("/", 1)[-1]
        script = script_map[target_os](origin).encode("utf-8")
        h.send_response(200)
        h.send_header("Content-Type", "text/plain; charset=utf-8")
        h.send_header("Content-Length", str(len(script)))
        h.end_headers()
        h.wfile.write(script)
        return True
    if path in (
        "/api/installer/download/soar-agent",
        "/api/installer/download/soar-agent-linux-arm64",
        "/api/installer/download/soar-agent.exe",
        "/api/installer/download/soar-agent-macos",
        "/api/installer/download/soar-agent-macos-arm64",
        "/api/installer/download/soar-agent-macos-x86_64",
    ):
        bin_name = path.rsplit("/", 1)[-1]
        found_path = fm._find_installer_binary(bin_name)
        if found_path:
            h.send_response(200)
            h.send_header("Content-Type", "application/octet-stream")
            h.send_header("Content-Length", str(os.path.getsize(found_path)))
            h.end_headers()
            with open(found_path, "rb") as bf:
                while chunk := bf.read(65536):
                    h.wfile.write(chunk)
        else:
            h._json(404, {"error": f"Binary {bin_name} is not available on the server yet"})
        return True
    if path in (
        "/api/installer/checksum/soar-agent",
        "/api/installer/checksum/soar-agent-linux-arm64",
        "/api/installer/checksum/soar-agent.exe",
        "/api/installer/checksum/soar-agent-macos",
        "/api/installer/checksum/soar-agent-macos-arm64",
        "/api/installer/checksum/soar-agent-macos-x86_64",
    ):
        bin_name = path.rsplit("/", 1)[-1]
        found_path = fm._find_installer_binary(bin_name)
        if not found_path:
            h._json(404, {"error": f"Binary {bin_name} is not available on the server yet"})
            return True
        digest = hashlib.sha256()
        with open(found_path, "rb") as bf:
            while chunk := bf.read(65536):
                digest.update(chunk)
        out = (digest.hexdigest() + "\n").encode("ascii")
        h.send_response(200)
        h.send_header("Content-Type", "text/plain; charset=utf-8")
        h.send_header("Content-Length", str(len(out)))
        h.end_headers()
        h.wfile.write(out)
        return True
    if path == "/api/settings/threat-intel":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return True
        h._json(200, fm._get_masked_settings())
        return True
    if path == "/api/settings/runtime-config":
        if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return True
        ai = fm._merge_ai_defaults(fm._get_system_setting("ai_config", fm.DEFAULT_AI_CONFIG))
        if not (ai.get("api_key") or "").strip():
            ai["api_key"] = fm._resolve_ai_key("", ai.get("primary_saved_key_id"), ai, "", ai.get("provider"))
        if not (ai.get("fallback_api_key") or "").strip():
            ai["fallback_api_key"] = fm._resolve_ai_key("", ai.get("fallback_saved_key_id"), ai, "", ai.get("fallback_provider"))
        ai.pop("saved_api_keys", None)
        ti = fm._get_system_setting("threat_intel_config", fm.DEFAULT_THREAT_INTEL_CONFIG)
        tg = fm._resolve_runtime_telegram_config()
        h._json(200, {"ai": ai, "threat_intel": ti, "telegram": tg})
        return True
    return False


def handle_post(h, parsed, fm):
    path = parsed.path
    if path == "/api/heartbeat":
        _post_heartbeat(h, fm)
    elif path == "/webhook-log":
        _post_webhook_log(h, fm)
    elif path == "/api/seen":
        _post_seen(h, fm)
    elif path == "/api/vt-cache/lookup":
        _post_vt_lookup(h, fm)
    elif path == "/api/vt-cache/store":
        _post_vt_store(h, fm)
    elif path == "/api/scan-result":
        _post_scan_result(h, fm)
    elif path == "/api/scan-results/analyze":
        _post_scan_analyze(h, fm)
    elif path in ("/api/keys", "/api/keys/revoke", "/api/keys/rotate"):
        _post_keys(h, path, fm)
    elif path == "/api/users":
        _post_users(h, fm)
    elif path in ("/api/auth/setup", "/api/auth/login", "/api/auth/mfa/setup", "/api/auth/mfa/verify"):
        _post_auth(h, path, fm)
    elif path in (
        "/api/enroll/request",
        "/api/enroll/approve",
        "/api/enroll/reject",
        "/api/enroll/revoke",
        "/api/enroll/rotate",
    ):
        _post_enroll(h, parsed, fm)
    elif path in (
        "/api/settings/threat-intel",
        "/api/settings/notifications",
        "/api/settings/ai/test",
        "/api/settings/ai/models",
        "/api/settings/telegram/test",
        "/api/notifications/test",
        "/api/notifications/dispatch",
        "/api/investigations",
        "/api/investigations/delete",
    ):
        _post_settings_and_investigations(h, path, fm)
    elif path == "/api/integrations/slack/interact":
        _post_slack_interact(h, fm)
    elif path == "/api/commands":
        _post_commands_queue(h, fm)
    elif path == "/api/commands/ack":
        _post_commands_ack(h, fm)
    elif path == "/api/triage":
        _post_triage(h, fm)
    elif path == "/api/hitl/resolve":
        _post_hitl_resolve(h, fm)
    elif path in ("/api/agent/webhook/alert", "/api/agent/webhook/phishing"):
        _post_agent_webhook_relay(h, path, fm)
    elif path in ("/api/ingest/falco", "/api/ingest/suricata", "/api/ingest/generic"):
        _post_external_ingest(h, path.rsplit("/", 1)[-1], fm)
    else:
        h._json(404, {"error": "not found"})


def _post_heartbeat(h, fm):
    j, err = h._read_json(max_bytes=65536)
    if err:
        return
    try:
        hid = str(j.get("id", "")).strip()
        if not hid:
            raise ValueError("need id")
        if not fm._is_agent_or_command_authorized(h.headers, hid):
            legacy_compat = os.environ.get("FLEET_LEGACY_HEARTBEAT_COMPAT", "").strip().lower() in ("1", "true", "yes")
            if not (legacy_compat and fm._valid_agent_id(hid)):
                h._unauthorized()
                return
            with _fleet_locks.STATE_LOCK:
                hb_existing = fm.HEARTBEATS.get(hid) or {}
                enrolled = (
                    bool(fm.FLEET_AGENT_POLL_TOKENS.get(hid))
                    or (hid in fm.HEARTBEATS and not hb_existing.get("revoked"))
                )
            if enrolled:
                try:
                    with closing(fm._db()) as conn:
                        st_row = conn.execute(
                            "SELECT status FROM enrolled_agents WHERE agent_id = ?",
                            (hid,),
                        ).fetchone()
                        if st_row and st_row["status"] == "revoked":
                            enrolled = False
                except Exception as db_exc:
                    print(f"heartbeat revocation check db error: {db_exc}", flush=True)
                    enrolled = False
            if not enrolled:
                h._unauthorized()
                return
            print(f"[compat] legacy unauthenticated heartbeat accepted for enrolled agent {hid} (upgrade soar-agent binary)", flush=True)
        _sent_ip = (j.get("ip") or "").strip()
        if _sent_ip in ("", "127.0.0.1", "0.0.0.0", "localhost", "::1"):
            _sent_ip = ""
        ip = _sent_ip or _fleet_sec.client_ip_from_headers(h.headers, h.client_address[0])
        _now = time.time()
        with _fleet_locks.STATE_LOCK:
            _prev = fm.HEARTBEATS.get(hid) or {}
            fm.HEARTBEATS[hid] = {
                "name": j.get("name", f"rust-agent-{hid}"),
                "ip": ip,
                "version": j.get("version", "0.1.0"),
                "os": j.get("os", "unknown"),
                "os_detail": str(j.get("os_detail") or "").strip()[:128],
                "arch": str(j.get("arch") or "").strip()[:32],
                "last_hash": j.get("last_hash", ""),
                "watch_paths": j.get("watch_paths", []),
                "last_seen": _now,
                "first_seen": _prev.get("first_seen") or _now,
                "cpu_pct": j.get("cpu_pct", 0),
                "ram_gb": j.get("ram_gb", {}),
            }
        fm._save_state()
        if "quarantined_files" in j and isinstance(j.get("quarantined_files"), list):
            _fleet_soc.sync_agent_quarantine_manifest(fm._db, hid, j.get("quarantined_files"))
        try:
            cpu = float(j.get("cpu_pct", 0) or 0)
        except (TypeError, ValueError):
            cpu = 0
        ram = j.get("ram_gb") or {}
        if cpu > 0 or (isinstance(ram, dict) and ram.get("total")):
            with _fleet_locks.METRICS_LOCK:
                hist = fm.METRICS.setdefault(hid, [])
                hist.append(
                    {
                        "ts": datetime.now(fm.WITA).isoformat(),
                        "cpu_pct": round(cpu, 2),
                        "ram_used": round(float(ram.get("used", 0) or 0), 2),
                        "ram_total": round(float(ram.get("total", 0) or 0), 2),
                    }
                )
                del hist[:-fm.METRICS_MAX]
        if j.get("last_hash") and j.get("last_path"):
            ev = {
                "id": uuid.uuid4().hex,
                "ts": datetime.now(fm.WITA).isoformat(),
                "agent": j.get("name", hid),
                "agent_id": hid,
                "path": j.get("last_path", ""),
                "hash": j.get("last_hash", ""),
                "status": j.get("last_status", "sent"),
            }
            with _fleet_locks.EVENTS_LOCK:
                fm.EVENTS.append(ev)
                del fm.EVENTS[:-fm.EVENTS_MAX]
            fm._event_store_insert(ev)
        h._json(200, {"status": "ok", "id": hid})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _extract_chain_fields(payload):
    """Ambil (command_line, parent_image, parent_command_line, image, rule_id) dari payload alert."""
    if not isinstance(payload, dict):
        return "", "", "", "", ""
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    ed = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    pc = data.get("process_chain") if isinstance(data.get("process_chain"), dict) else {}
    ch = payload.get("chain") if isinstance(payload.get("chain"), dict) else {}
    rule = payload.get("rule") if isinstance(payload.get("rule"), dict) else {}

    def pick(*keys):
        for src in (ch, ed, pc, data, payload):
            for k in keys:
                val = src.get(k)
                if isinstance(val, str) and val.strip():
                    return val.strip()[:2048]
        return ""

    cmd_line = pick("command_line", "commandLine")
    parent_img = pick("parent_image", "parentImage")
    parent_cmd = pick("parent_command_line", "parentCommandLine")
    image = pick("image", "path", "filepath")
    rule_id = str(payload.get("rule_id") or rule.get("id") or "").strip()[:32]
    return cmd_line, parent_img, parent_cmd, image, rule_id


def _cache_chain_context(fm, agent_id, rule_id, image, cmd_line, parent_img, parent_cmd):
    if not agent_id or not (cmd_line or parent_img or parent_cmd):
        return
    cache = getattr(fm, "CHAIN_CONTEXT_CACHE", None)
    if not isinstance(cache, dict):
        return
    now = time.time()
    ttl = getattr(fm, "CHAIN_CONTEXT_TTL", 300)
    max_items = getattr(fm, "CHAIN_CONTEXT_MAX", 500)
    ctx = {
        "ts": now,
        "command_line": cmd_line,
        "parent_image": parent_img,
        "parent_command_line": parent_cmd,
    }
    keys = [(agent_id, rule_id, image), (agent_id, rule_id, "")]
    with _fleet_locks.EVENTS_LOCK:
        stale = [k for k, v in cache.items() if now - v.get("ts", 0) > ttl]
        for k in stale:
            cache.pop(k, None)
        for k in keys:
            if k[1] or k[2]:
                cache[k] = ctx
        while len(cache) > max_items:
            oldest = min(cache.items(), key=lambda kv: kv[1].get("ts", 0))[0]
            cache.pop(oldest, None)


def _lookup_chain_context(fm, agent_id, rule_id, path_val):
    cache = getattr(fm, "CHAIN_CONTEXT_CACHE", None)
    if not isinstance(cache, dict) or not agent_id:
        return "", "", ""
    now = time.time()
    ttl = getattr(fm, "CHAIN_CONTEXT_TTL", 300)
    with _fleet_locks.EVENTS_LOCK:
        for k in ((agent_id, rule_id, path_val), (agent_id, rule_id, ""), (agent_id, "", path_val)):
            item = cache.get(k)
            if item and now - item.get("ts", 0) <= ttl:
                return (
                    item.get("command_line", ""),
                    item.get("parent_image", ""),
                    item.get("parent_command_line", ""),
                )
    return "", "", ""


def _post_webhook_log(h, fm):
    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    j, err = h._read_json(max_bytes=131072)
    if err:
        return
    try:
        sc = j.get("syscheck") or {}
        raw_aid = str(j.get("agent_id") or "-").strip()
        aid_val = raw_aid.zfill(3) if raw_aid.isdigit() else raw_aid
        path_val = j.get("path") or sc.get("path") or "-"
        hash_val = j.get("hash") or sc.get("sha256_after") or sc.get("sha256") or ""
        rule_id_val = str(j.get("rule_id") or "")
        if not rule_id_val and hash_val:
            parsed_rule, _ = _fleet_soc.parse_chain_rule_from_hash(hash_val)
            if parsed_rule:
                rule_id_val = parsed_rule
        cmd_line, parent_img, parent_cmd, _, _ = _extract_chain_fields(j)
        if not (cmd_line or parent_img or parent_cmd):
            cmd_line, parent_img, parent_cmd = _lookup_chain_context(
                fm, aid_val, rule_id_val, str(path_val)
            )
        ev = {
            "id": uuid.uuid4().hex,
            "ts": j.get("ts") or datetime.now(fm.WITA).isoformat(),
            "agent": j.get("agent", "-"),
            "agent_id": aid_val,
            "path": path_val,
            "hash": hash_val,
            "severity": j.get("severity", "INFO"),
            "status": j.get("status", "alerted"),
            "ai": j.get("ai", ""),
            "url": j.get("url", ""),
            "verdict": j.get("verdict", ""),
            "rule_id": rule_id_val,
            "rule_level": j.get("rule_level"),
            "rule_desc": str(j.get("rule_desc") or ""),
            "size": str(j.get("size") or sc.get("size_after") or sc.get("size") or ""),
            "perm": str(j.get("perm") or sc.get("perm_after") or sc.get("perm") or ""),
            "uname": str(j.get("uname") or sc.get("uname_after") or sc.get("uname") or ""),
            "uid": str(j.get("uid") if j.get("uid") is not None else sc.get("uid_after") or sc.get("uid") or ""),
            "gname": str(j.get("gname") or sc.get("gname_after") or sc.get("gname") or ""),
            "gid": str(j.get("gid") if j.get("gid") is not None else sc.get("gid_after") or sc.get("gid") or ""),
            "mtime": fm._to_utc_iso(j.get("mtime") or sc.get("mtime_after") or sc.get("mtime") or ""),
            "inode": str(j.get("inode") if j.get("inode") is not None else sc.get("inode_after") or sc.get("inode") or ""),
            "md5": str(j.get("md5") or sc.get("md5_after") or sc.get("md5") or ""),
            "sha1": str(j.get("sha1") or sc.get("sha1_after") or sc.get("sha1") or ""),
            "command_line": cmd_line,
            "parent_image": parent_img,
            "parent_command_line": parent_cmd,
        }
        with _fleet_locks.EVENTS_LOCK:
            fm.EVENTS.append(ev)
            del fm.EVENTS[:-fm.EVENTS_MAX]
        fm._event_store_insert(ev)
        ev_status = str(ev.get("status") or "").strip().lower()
        ev_action = str(j.get("action") or "").strip().lower()
        if (
            ev_status in ("quarantined", "sinkholed", "blocked", "analyst-quarantine", "analyst-sinkhole")
            or ev_action in ("quarantine", "sinkhole", "block_ip")
        ):
            _fleet_soc.sync_decision_triage(
                fm._db,
                agent_id=ev.get("agent_id", ""),
                event_hash=ev.get("hash", ""),
                event_id=ev["id"],
                target=ev.get("path") or ev.get("url") or "",
                triage_status="contained",
                note=str(ev.get("ai") or "Handled automatically by a str8 playbook"),
                updated_by=str(j.get("by") or "soar-playbook"),
                max_ts_utc=fm._to_utc_iso(ev["ts"]),
            )
        elif ev_status == "analyst-fp" or ev_action == "false_positive":
            _fleet_soc.sync_decision_triage(
                fm._db,
                agent_id=ev.get("agent_id", ""),
                event_hash=ev.get("hash", ""),
                event_id=ev["id"],
                triage_status="false_positive",
                note=str(ev.get("ai") or "False positive via HITL"),
                updated_by=str(j.get("by") or "soar-hitl"),
                max_ts_utc=fm._to_utc_iso(ev["ts"]),
            )
        elif ev_status == "analyst-ack" or ev_action == "acknowledged":
            _fleet_soc.sync_decision_triage(
                fm._db,
                agent_id=ev.get("agent_id", ""),
                event_hash=ev.get("hash", ""),
                event_id=ev["id"],
                triage_status="investigating",
                note=str(ev.get("ai") or "Ditinjau analis via HITL"),
                updated_by=str(j.get("by") or "soar-hitl"),
                max_ts_utc=fm._to_utc_iso(ev["ts"]),
            )
        h._json(200, {"status": "ok", "id": ev["id"]})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_seen(h, fm):
    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    j, err = h._read_json(max_bytes=8192)
    if err:
        return
    try:
        key = str(j.get("key", "")).strip()
        if not key:
            raise ValueError("need key")
        if len(key) > 512:
            raise ValueError("key is too long")
        try:
            window = int(j.get("window_secs", 300))
        except (TypeError, ValueError):
            window = 300
        window = max(10, min(window, 3600))
        peek = bool(j.get("peek", False))
        now = time.time()
        with _fleet_locks.SEEN_LOCK:
            for k in [k for k, ts in list(fm.SEEN.items()) if now - ts > window]:
                fm.SEEN.pop(k, None)
            if key in fm.SEEN:
                dup = True
            else:
                if not peek:
                    fm.SEEN[key] = now
                dup = False
        h._json(200, {"duplicate": dup})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_vt_lookup(h, fm):
    ok, _ = h._require_command_or_scope("read:intel")
    if not ok:
        return
    j, err = h._read_json(max_bytes=8192)
    if err:
        return
    try:
        hx = str(j.get("hash", "")).strip().lower()
        if not fm._is_hex_hash(hx):
            raise ValueError("hash must be 32, 40 or 64 hex characters")
        now = time.time()
        with _fleet_locks.VT_CACHE_LOCK:
            fm.VT_CACHE_STATS["lookups"] += 1
            ent = fm.VT_CACHE.get(hx)
            if ent and now - ent.get("stored_at", 0) < ent.get("ttl", 0):
                fm.VT_CACHE_STATS["hits"] += 1
                resp_obj = {
                    "hit": True,
                    "hash": hx,
                    "stats": ent.get("stats"),
                    "known": ent.get("known", False),
                    "malicious": ent.get("malicious", 0),
                    "threat_label": ent.get("threat_label", ""),
                    "threat_categories": ent.get("threat_categories") or [],
                    "age_secs": int(now - ent["stored_at"]),
                    "ttl_secs": ent.get("ttl"),
                }
            else:
                fm.VT_CACHE_STATS["misses"] += 1
                fm.VT_CACHE.pop(hx, None)
                resp_obj = {"hit": False, "hash": hx}
        h._json(200, resp_obj)
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_vt_store(h, fm):
    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    j, err = h._read_json(max_bytes=16384)
    if err:
        return
    try:
        hx = str(j.get("hash", "")).strip().lower()
        if not fm._is_hex_hash(hx):
            raise ValueError("hash must be 32, 40 or 64 hex characters")
        now = time.time()
        if j.get("not_found"):
            ent = {
                "stats": None,
                "known": False,
                "malicious": 0,
                "threat_label": "",
                "threat_categories": [],
                "stored_at": now,
                "ttl": fm.VT_TTL_UNKNOWN,
            }
        else:
            stats = j.get("stats")
            if not isinstance(stats, dict):
                raise TypeError("needs stats (object) or not_found true")
            slim = {
                k: int(stats.get(k, 0) or 0)
                for k in ("malicious", "suspicious", "undetected", "harmless", "timeout")
            }
            malicious = slim["malicious"]
            threat_label = str(j.get("threat_label") or "").strip()[:120]
            raw_cats = j.get("threat_categories")
            threat_categories = (
                [str(c).strip()[:40] for c in raw_cats if str(c).strip()][:10]
                if isinstance(raw_cats, list)
                else []
            )
            ent = {
                "stats": slim,
                "known": True,
                "malicious": malicious,
                "threat_label": threat_label,
                "threat_categories": threat_categories,
                "stored_at": now,
                "ttl": fm._vt_ttl_secs(malicious, True),
            }
        with _fleet_locks.VT_CACHE_LOCK:
            fm.VT_CACHE[hx] = ent
            fm.VT_CACHE_STATS["stores"] += 1
            cache_size = len(fm.VT_CACHE)
        fm._vt_cache_prune(now)
        fm._vt_cache_save()
        h._json(200, {"status": "ok", "hash": hx, "ttl_secs": ent["ttl"], "cache_size": cache_size})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_scan_result(h, fm):
    j, err = h._read_json(max_bytes=1048576)
    if err:
        return
    try:
        aid = str(j.get("agent_id", "")).strip()
        if not aid:
            raise ValueError("need agent_id")
        if not fm._is_agent_or_command_authorized(h.headers, aid):
            h._unauthorized()
            return
        if not isinstance(j.get("files"), list):
            raise TypeError("files must be a list")
        now = time.time()
        files = []
        new_hashes = 0
        malicious_hashes = 0
        risky_files = 0
        total_bytes = 0
        seen_batch = []
        async_enabled = not bool(os.environ.get("SOAR_DISABLE_SCAN_ASYNC"))
        with _fleet_locks.SCAN_LOCK, _fleet_locks.VT_CACHE_LOCK:
            for f in j["files"][:fm.SCAN_FILES_MAX]:
                if not isinstance(f, dict):
                    continue
                hx = str(f.get("sha256", "")).strip().lower()
                if len(hx) != 64:
                    continue
                size = int(f.get("size", 0) or 0)
                fpath = str(f.get("path", ""))
                meta = _fleet_scan.classify_file_risk(fpath)
                vt_ent = fm.VT_CACHE.get(hx)
                vt_mal = int(vt_ent.get("malicious", 0)) if isinstance(vt_ent, dict) else 0
                vt_stats = vt_ent.get("stats") if isinstance(vt_ent, dict) else None
                vt_total = sum(int(v or 0) for v in vt_stats.values()) if isinstance(vt_stats, dict) else 0
                vt_status = "malicious" if vt_mal >= 1 else ("clean" if isinstance(vt_ent, dict) and vt_ent.get("known") else "unknown")
                is_new = hx not in fm.KNOWN_HASHES
                entry = {
                    "path": fpath,
                    "size": size,
                    "sha256": hx,
                    "ext": meta["ext"],
                    "risky_ext": meta["risky_ext"],
                    "double_ext": meta["double_ext"],
                    "quarantined": meta["quarantined"],
                    "new": is_new,
                    "vt_malicious": vt_mal,
                    "vt_total": vt_total,
                    "vt_status": vt_status,
                }
                entry["threat_level"] = _fleet_scan.compute_threat_level(entry)
                entry["malicious"] = entry["threat_level"] == "malicious"
                if entry["malicious"]:
                    malicious_hashes += 1
                if meta["risky_ext"] or meta["double_ext"]:
                    risky_files += 1
                files.append(entry)
                if is_new:
                    new_hashes += 1
                fm.KNOWN_HASHES[hx] = now
                seen_batch.append(hx)
                total_bytes += size
            if len(fm.KNOWN_HASHES) > fm.KNOWN_HASHES_MAX:
                oldest = sorted(fm.KNOWN_HASHES.items(), key=lambda kv: kv[1])
                for k, _ in oldest[: len(fm.KNOWN_HASHES) - fm.KNOWN_HASHES_MAX]:
                    fm.KNOWN_HASHES.pop(k, None)
            files.sort(key=_fleet_scan.file_sort_key)
            scanned = len(files)
            next_gen = max(
                int(fm._SCAN_GENERATIONS.get(aid, 0) or 0),
                int((fm.SCAN_RESULTS.get(aid) or {}).get("scan_gen") or 0),
            ) + 1
            fm._SCAN_GENERATIONS[aid] = next_gen
            result = {
                "agent_id": aid,
                "agent_name": str(j.get("agent_name", "")),
                "path": str(j.get("path", "")),
                "trigger": str(j.get("trigger", "on-demand")),
                "started": j.get("started") or datetime.now(fm.WITA).isoformat(),
                "finished": datetime.now(fm.WITA).isoformat(),
                "elapsed_ms": int(j.get("elapsed_ms", 0) or 0),
                "scanned": scanned,
                "new_hashes": new_hashes,
                "known_hashes": scanned - new_hashes,
                "malicious_hashes": malicious_hashes,
                "risky_files": risky_files,
                "misp_hits": 0,
                "mb_hits": 0,
                "total_bytes": int(j.get("total_bytes", 0) or 0) or total_bytes,
                "truncated": bool(j.get("truncated")),
                "analysis_status": "running" if async_enabled else "idle",
                "ai_triage": None,
                "files": files,
                "scan_gen": next_gen,
            }
            fm.SCAN_RESULTS[aid] = result
            fm.SCAN_HISTORY.append({k: v for k, v in result.items() if k != "files"})
            del fm.SCAN_HISTORY[:-fm.SCAN_HISTORY_MAX]
        fm._scan_store_save(result, seen_hashes=seen_batch, now_ts=now)
        if async_enabled:
            fm._trigger_scan_analysis_async(aid, next_gen)
        h._json(200, {"status": "ok", "scan": {k: v for k, v in result.items() if k != "files"}})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_scan_analyze(h, fm):
    ok, key_info = h._require_command_or_scope("write:actions")
    if not ok:
        return
    j, err = h._read_json(max_bytes=4096)
    if err:
        return
    aid = str(j.get("agent_id", "")).strip()
    if not aid:
        h._json(400, {"error": "agent_id is required"})
        return
    enriched = fm._run_scan_enrichment_and_ai(aid, run_active_intel=True, run_ai=True)
    if not enriched:
        h._json(404, {"error": "No scan results for this agent yet"})
        return
    scopes = key_info.get("scopes", []) if isinstance(key_info, dict) else []
    can_read_details = (key_info is None) or ("*" in scopes) or ("read:fleet" in scopes)
    if not can_read_details:
        h._json(200, {"status": "ok", "agent_id": aid, "analysis_status": enriched.get("analysis_status", "done")})
        return
    h._json(200, {"status": "ok", "scan": enriched})


def _post_keys(h, path, fm):
    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    if path == "/api/keys":
        data, err = h._read_json(max_bytes=16384)
        if err:
            return
        try:
            name = str(data.get("name", "AI Agent")).strip()
            scopes = data.get("scopes", ["read:fleet", "read:intel"])
            if not isinstance(scopes, list):
                scopes = ["read:fleet", "read:intel"]
            created = fm._api_key_create(name, scopes)
            fm._record_audit(
                "apikey.create",
                target=created["id"],
                detail={"name": created["name"], "scopes": created["scopes"], "prefix": created["prefix"]},
                actor=str(data.get("actor") or "admin"),
                role="admin",
                ip=h.client_address[0],
            )
            h._json(201, created)
        except Exception as e:
            h._json(400, {"error": str(e)})
        return
    if path == "/api/keys/revoke":
        data, err = h._read_json(max_bytes=8192)
        if err:
            return
        try:
            key_id = str(data.get("id", "")).strip()
            if not key_id:
                h._json(400, {"error": "key id is required"})
                return
            ok = fm._api_key_revoke(key_id)
            fm._record_audit(
                "apikey.revoke",
                target=key_id,
                status="ok" if ok else "error",
                actor=str(data.get("actor") or "admin"),
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"revoked": ok, "id": key_id})
        except Exception as e:
            h._json(400, {"error": str(e)})
        return
    data, err = h._read_json(max_bytes=8192)
    if err:
        return
    try:
        key_id = str(data.get("id", "")).strip()
        if not key_id:
            h._json(400, {"error": "key id is required"})
            return
        rotated = fm._api_key_rotate(key_id)
        if not rotated:
            fm._record_audit(
                "apikey.rotate",
                target=key_id,
                status="error",
                actor=str(data.get("actor") or "admin"),
                role="admin",
                ip=h.client_address[0],
            )
            h._json(404, {"error": "API key not found or already revoked"})
            return
        old_prefix = rotated.pop("old_prefix", "")
        fm._record_audit(
            "apikey.rotate",
            target=key_id,
            detail={
                "new_id": rotated["id"],
                "name": rotated["name"],
                "scopes": rotated["scopes"],
                "old_prefix": old_prefix,
                "new_prefix": rotated["prefix"],
            },
            actor=str(data.get("actor") or "admin"),
            role="admin",
            ip=h.client_address[0],
        )
        h._json(200, rotated)
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_users(h, fm):
    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    data, err = h._read_json(max_bytes=32768)
    if err:
        return
    try:
        action = data.get("action", "create")
        actor = str(data.get("actor") or "admin")
        if action == "create":
            created = fm._user_create(
                username=data.get("username", ""),
                password=data.get("password", ""),
                role=data.get("role", "viewer"),
                email=data.get("email", ""),
                name=data.get("name", ""),
            )
            cf_sync = fm._sync_cloudflare_access_policy()
            fm._record_audit(
                "user.create",
                target=created["username"],
                detail={"id": created["id"], "role": created["role"], "email": created.get("email", "")},
                actor=actor,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(201, {"success": True, "user": created, "cloudflare_sync": cf_sync})
        elif action == "update":
            user_id = data.get("id") or data.get("user_id")
            updated = fm._user_update(user_id, data)
            cf_sync = fm._sync_cloudflare_access_policy()
            fm._record_audit(
                "user.update",
                target=str(user_id),
                detail={"username": updated.get("username"), "role": updated.get("role"), "active": updated.get("active")},
                actor=actor,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, "user": updated, "cloudflare_sync": cf_sync})
        elif action == "delete":
            user_id = data.get("id") or data.get("user_id")
            ok = fm._user_delete(user_id)
            cf_sync = fm._sync_cloudflare_access_policy() if ok else fm._cf_sync_status_summary()
            fm._record_audit(
                "user.delete",
                target=str(user_id),
                status="ok" if ok else "error",
                actor=actor,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": ok, "id": user_id, "cloudflare_sync": cf_sync})
        elif action in ("sync_cloudflare", "sync_cf"):
            cf_sync = fm._sync_cloudflare_access_policy()
            fm._record_audit(
                "cloudflare.sync",
                target=str(cf_sync.get("policy_name") or "access_policy"),
                status="ok" if cf_sync.get("synced") else str(cf_sync.get("status") or "error"),
                detail=cf_sync.get("detail", ""),
                actor=actor,
                role="admin",
                ip=h.client_address[0],
            )
            if cf_sync.get("configured") and cf_sync.get("status") == "error":
                h._json(502, {"success": False, "error": cf_sync.get("detail"), "cloudflare_sync": cf_sync})
            else:
                h._json(200, {"success": bool(cf_sync.get("synced")), "cloudflare_sync": cf_sync})
        elif action == "touch_login":
            ok = fm._user_touch_login(
                username=str(data.get("username", "")),
                email=str(data.get("email", "")),
            )
            h._json(200, {"success": ok})
        elif action == "reset_mfa":
            user_id = data.get("id") or data.get("user_id") or ""
            res = fm._user_mfa_disable(user_id=str(user_id), admin_override=True)
            fm._record_audit(
                "user.mfa.reset",
                target=str(res.get("username") or user_id),
                status="ok",
                actor=actor,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, **res})
        else:
            h._json(400, {"error": f"unknown action '{action}'"})
    except ValueError as ve:
        h._json(400, {"error": str(ve)})
    except Exception as e:
        h._json(500, {"error": str(e)})


def _post_auth(h, path, fm):
    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    data, err = h._read_json(max_bytes=8192)
    if err:
        return
    if path == "/api/auth/setup":
        actor_ip = str(data.get("actor_ip") or h.client_address[0])
        rl_key = f"setup:{actor_ip}"
        if not fm._check_login_rate_limit(rl_key):
            h._json(429, {"error": "Too many setup attempts. Try again later."})
            return
        try:
            username = str(data.get("username", "admin")).strip() or "admin"
            password = str(data.get("password", ""))
            email = str(data.get("email", "")).strip()
            name = str(data.get("name", "")).strip()
            user = fm._user_setup_create_first_admin(
                username=username,
                password=password,
                email=email,
                name=name,
            )
            fm._clear_login_failures(rl_key)
            fm._record_audit(
                "auth.setup.first_admin",
                target=user.get("username", username),
                status="ok",
                actor=user.get("email") or user.get("username") or username,
                role="admin",
                ip=actor_ip,
            )
            h._json(201, {"success": True, "user": user})
        except PermissionError as pe:
            fm._record_login_failure(rl_key)
            h._json(403, {"error": str(pe)})
        except RuntimeError as re_err:
            fm._record_login_failure(rl_key)
            h._json(409, {"error": str(re_err)})
        except ValueError as ve:
            fm._record_login_failure(rl_key)
            h._json(400, {"error": str(ve)})
        except Exception as e:
            h._json(500, {"error": str(e)})
        return
    if path == "/api/auth/login":
        try:
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            actor_ip = str(data.get("actor_ip") or h.client_address[0]).strip()[:64] or h.client_address[0]
            rl_key = f"{actor_ip}:{username.lower()}"
            if not fm._check_login_rate_limit(rl_key):
                fm._record_audit(
                    "auth.login.failed",
                    target=username,
                    status="denied",
                    detail="rate_limited",
                    actor=username or "anonymous",
                    ip=actor_ip,
                )
                h._json(429, {"error": "Too many failed sign-ins. Try again later."})
                return
            user = fm._user_authenticate(username, password)
            if not user:
                fm._record_login_failure(rl_key)
                fm._record_audit(
                    "auth.login.failed",
                    target=username,
                    status="denied",
                    detail="invalid_credentials",
                    actor=username or "anonymous",
                    ip=actor_ip,
                )
                h._json(401, {"error": "Wrong username or password, or the account is disabled"})
                return
            fm._clear_login_failures(rl_key)
            mfa_required = bool(user.get("totp_enabled"))
            fm._record_audit(
                "auth.login.mfa_challenge" if mfa_required else "auth.login.success",
                target=user.get("username", username),
                status="ok",
                actor=user.get("email") or user.get("username") or username,
                role=user.get("role", ""),
                ip=actor_ip,
            )
            h._json(200, {"success": True, "mfa_required": mfa_required, "user": user})
        except Exception as e:
            h._json(400, {"error": str(e)})
        return
    if path == "/api/auth/mfa/setup":
        action = str(data.get("action", "start")).strip()
        username = str(data.get("username", "")).strip()
        email = str(data.get("email", "")).strip()
        actor = email or username or "user"
        actor_ip = str(data.get("actor_ip") or h.client_address[0])
        identity = (email or username or "anonymous").lower()
        rl_key = f"mfa-setup:{actor_ip}:{identity}"
        rate_limited_actions = ("confirm", "disable", "regenerate_recovery")
        try:
            if action in rate_limited_actions and not fm._check_login_rate_limit(rl_key):
                fm._record_audit(
                    "user.mfa.setup_denied",
                    target=identity,
                    status="denied",
                    detail="rate_limited",
                    actor=actor,
                    ip=actor_ip,
                )
                h._json(429, {"error": "Too many MFA attempts. Try again later."})
                return
            if action == "start":
                res = fm._user_mfa_setup_start(username=username, email=email)
                fm._record_audit("user.mfa.setup_start", target=res.get("username", actor), actor=actor, ip=actor_ip)
                h._json(200, {"success": True, **res})
            elif action == "confirm":
                code = str(data.get("code", "")).strip()
                res = fm._user_mfa_setup_confirm(username=username, email=email, code=code)
                fm._clear_login_failures(rl_key)
                fm._record_audit("user.mfa.enabled", target=res.get("username", actor), actor=actor, ip=actor_ip)
                h._json(200, {"success": True, **res})
            elif action == "disable":
                code = str(data.get("code", "")).strip()
                res = fm._user_mfa_disable(username=username, email=email, code=code)
                fm._clear_login_failures(rl_key)
                fm._record_audit("user.mfa.disabled", target=res.get("username", actor), actor=actor, ip=actor_ip)
                h._json(200, {"success": True, **res})
            elif action == "regenerate_recovery":
                code = str(data.get("code", "")).strip()
                res = fm._user_mfa_regenerate_recovery(username=username, email=email, code=code)
                fm._clear_login_failures(rl_key)
                fm._record_audit("user.mfa.recovery_regen", target=username or email, actor=actor, ip=actor_ip)
                h._json(200, {"success": True, **res})
            else:
                h._json(400, {"error": f"unknown action '{action}'"})
        except ValueError as ve:
            if action in rate_limited_actions:
                fm._record_login_failure(rl_key)
            h._json(400, {"error": str(ve)})
        except Exception as e:
            h._json(500, {"error": str(e)})
        return
    try:
        username = str(data.get("username", "")).strip()
        email = str(data.get("email", "")).strip()
        code = str(data.get("code", "")).strip()
        complete_login = bool(data.get("complete_login", False))
        actor_ip = str(data.get("actor_ip") or h.client_address[0])
        identity = (email or username or "anonymous").lower()
        rl_key = f"mfa:{actor_ip}:{identity}"
        if not fm._check_login_rate_limit(rl_key):
            fm._record_audit(
                "auth.mfa.failed",
                target=identity,
                status="denied",
                detail="rate_limited",
                actor=identity,
                ip=actor_ip,
            )
            h._json(429, {"error": "Too many MFA attempts. Try again later."})
            return
        ok, payload, msg = fm._user_mfa_verify(
            username=username,
            email=email,
            code=code,
            complete_login=complete_login,
        )
        if not ok:
            fm._record_login_failure(rl_key)
            fm._record_audit(
                "auth.mfa.failed",
                target=identity,
                status="denied",
                detail=msg or "invalid_code",
                actor=identity,
                ip=actor_ip,
            )
            h._json(401, {"error": msg or "Invalid authenticator code"})
            return
        fm._clear_login_failures(rl_key)
        verified_user = (payload or {}).get("user") or {}
        fm._record_audit(
            "auth.login.mfa_success" if complete_login else "auth.mfa.verified",
            target=verified_user.get("username", identity),
            status="ok",
            detail=str((payload or {}).get("method", "totp")),
            actor=verified_user.get("email") or verified_user.get("username") or identity,
            role=verified_user.get("role", ""),
            ip=actor_ip,
        )
        h._json(200, {"success": True, **(payload or {})})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_enroll(h, parsed, fm):
    path = parsed.path
    if path == "/api/enroll/request":
        data, err = h._read_json(max_bytes=8192)
        if err:
            return
        fmt = (urllib.parse.parse_qs(parsed.query).get("format", [""])[0] or "").strip().lower()
        client_ip = _fleet_sec.client_ip_from_headers(h.headers, h.client_address[0])
        req_max = _env_int_limit("ENROLL_RATE_LIMIT_MAX", 10)
        if not _ENROLL_REQUEST_LIMITER.consume(client_ip, max_attempts=req_max):
            _enroll_error(h, fmt, 429, "Too many enrollment requests; try again later.")
            return
        try:
            hostname = str(data.get("hostname", "")).strip()
            os_name = str(data.get("os", "linux")).strip()
            arch = str(data.get("arch", "x86_64")).strip()
            req = fm._enroll_request_create(hostname, os_name, arch, client_ip)
            if fmt == "text":
                h._plain_kv(
                    201,
                    [
                        ("request_id", req["request_id"]),
                        ("claim_secret", req["claim_secret"]),
                        ("status", "pending"),
                    ],
                )
                return
            h._json(
                201,
                {
                    "success": True,
                    "request_id": req["request_id"],
                    "claim_secret": req["claim_secret"],
                    "status": "pending",
                },
            )
        except _fleet_enroll.EnrollmentCapacityError as cap_err:
            _enroll_error(h, fmt, 429, str(cap_err))
        except Exception as e:
            _enroll_error(h, fmt, 400, str(e))
        return
    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    max_b = 16384 if path == "/api/enroll/approve" else 8192
    data, err = h._read_json(max_bytes=max_b)
    if err:
        return
    try:
        if path == "/api/enroll/approve":
            req_id = str(data.get("request_id", "")).strip()
            approved_by = str(data.get("approved_by", "admin")).strip()
            res = fm._enroll_request_approve(req_id, data.get("agent_id"), data.get("agent_name"), approved_by)
            fm._record_audit(
                "enroll.approve",
                target=res["agent_id"],
                detail={"request_id": req_id, "agent_name": res["agent_name"]},
                actor=approved_by,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, "agent": res})
        elif path == "/api/enroll/reject":
            req_id = str(data.get("request_id", "")).strip()
            rejected_by = str(data.get("rejected_by", "admin")).strip()
            res = fm._enroll_request_reject(req_id, rejected_by)
            fm._record_audit(
                "enroll.reject",
                target=req_id,
                actor=rejected_by,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, "result": res})
        elif path == "/api/enroll/revoke":
            aid = str(data.get("agent_id", "")).strip()
            revoked_by = str(data.get("revoked_by") or data.get("actor") or "admin").strip()
            reason = str(data.get("reason", "")).strip()
            remove_hb = bool(data.get("remove_heartbeat", False))
            res = fm._enroll_agent_revoke(
                aid, revoked_by=revoked_by, reason=reason, remove_heartbeat=remove_hb
            )
            fm._record_audit(
                "enroll.revoke",
                target=aid,
                detail={"reason": reason, "removed_from_roster": remove_hb},
                actor=revoked_by,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, "result": res})
        else:
            aid = str(data.get("agent_id", "")).strip()
            rotated_by = str(data.get("rotated_by") or data.get("actor") or "admin").strip()
            res = fm._enroll_agent_rotate_token(aid, rotated_by=rotated_by)
            fm._record_audit(
                "enroll.rotate",
                target=aid,
                detail={"agent_name": res["agent_name"], "token_prefix": res["token_prefix"]},
                actor=rotated_by,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, "result": res})
    except ValueError as ve:
        h._json(400, {"error": str(ve)})
    except Exception as e:
        h._json(500, {"error": str(e)})


def _post_settings_and_investigations(h, path, fm):
    if path == "/api/investigations":
        valid_key, key_info = fm._verify_api_key(h.headers, "write:investigations")
        if not valid_key:
            valid_key, key_info = fm._verify_api_key(h.headers, "write:actions")
        if not valid_key and not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return
        data, err = h._read_json(max_bytes=131072)
        if err:
            return
        try:
            actor = (
                f"api_key:{key_info['name']}"
                if valid_key and key_info
                else (str(data.get("created_by") or "").strip() or "dashboard-admin")
            )
            created = fm._investigation_create(data, created_by=actor)
            h._json(201, {"success": True, "investigation": created})
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    if path == "/api/notifications/dispatch":
        valid_key, key_info = fm._verify_api_key(h.headers, "write:actions")
        if not valid_key and not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
            h._unauthorized()
            return
        data, err = h._read_json(max_bytes=65536)
        if err:
            return
        try:
            alert = data.get("alert") if isinstance(data.get("alert"), dict) else data
            channels = data.get("channels") if isinstance(data.get("channels"), list) else None
            cfg = fm._resolve_runtime_notifications_config()
            res = _fleet_notif.dispatch_alert(cfg, alert, channels=channels)
            h._json(200, res)
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    if not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return

    if path == "/api/settings/notifications":
        data, err = h._read_json(max_bytes=65536)
        if err:
            return
        try:
            updated_by = str(data.get("updated_by", "admin")).strip()
            wrapped = (
                data
                if "notification_channels_config" in data or "notifications" in data
                else {"notification_channels_config": data}
            )
            res = fm._update_system_settings(wrapped, updated_by)
            fm._record_audit(
                "settings.update",
                target="notification_channels",
                detail={"channels": [c for c in _fleet_notif.SUPPORTED_CHANNELS if c in (wrapped.get("notification_channels_config") or wrapped.get("notifications") or {})]},
                actor=updated_by,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, "notification_channels_config": res.get("notification_channels_config")})
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    if path == "/api/notifications/test":
        data, err = h._read_json(max_bytes=32768)
        if err:
            return
        try:
            ch = str(data.get("channel") or "").strip().lower()
            runtime_cfg = fm._resolve_runtime_notifications_config()
            stored_ch_cfg = dict(runtime_cfg.get(ch) or {})
            ch_cfg = dict(stored_ch_cfg)
            override = data.get("config")
            if isinstance(override, dict):
                url_fields = ("url", "api_url", "webhook_url")
                secret_fields = (
                    "routing_key",
                    "hmac_secret",
                    "signing_secret",
                    "bot_token",
                    "api_key",
                    "auth_header",
                )
                origin_changed = False
                for uf in url_fields:
                    if uf in override and override[uf] is not None:
                        ov_url = str(override[uf]).strip()
                        if ov_url and "•" not in ov_url:
                            if _fleet_notif.url_origin(ov_url) != _fleet_notif.url_origin(stored_ch_cfg.get(uf)):
                                origin_changed = True
                if origin_changed:
                    for sf in secret_fields:
                        ch_cfg.pop(sf, None)
                for k, v in override.items():
                    if isinstance(v, str) and "•" in v:
                        continue
                    if v is not None:
                        ch_cfg[k] = v
            sample_alert = data.get("alert") if isinstance(data.get("alert"), dict) else {
                "title": "str8 Notification Channel Verification",
                "severity": "MEDIUM",
                "agent_id": "000",
                "agent_name": "str8-control-plane",
                "target": "/verification/test-alert",
                "status": "test",
                "summary": "Connectivity test triggered from str8 control plane.",
                "hitl": False,
            }
            res = _fleet_notif.send_channel_alert(ch, ch_cfg, sample_alert)
            h._json(200, {"success": bool(res.get("ok")), **res})
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    if path == "/api/settings/threat-intel":
        data, err = h._read_json(max_bytes=2097152)
        if err:
            return
        try:
            updated_by = str(data.get("updated_by", "admin")).strip()
            res = fm._update_system_settings(data, updated_by)
            fm._record_audit(
                "settings.update",
                target="ai_and_threat_intel",
                detail={"sections": [k for k in ("ai_config", "threat_intel_config", "telegram_config", "ai", "threat_intel") if k in data]},
                actor=updated_by,
                role="admin",
                ip=h.client_address[0],
            )
            h._json(200, {"success": True, "settings": res})
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    if path == "/api/settings/ai/test":
        data, err = h._read_json(max_bytes=65536)
        if err:
            return
        try:
            res = fm._test_ai_inference(
                data.get("provider", "google"),
                data.get("model", "gemini-2.5-flash"),
                data.get("prompt", ""),
                api_key=data.get("api_key"),
                base_url=data.get("base_url"),
                fallback_config=data.get("fallback"),
                temperature=data.get("temperature", 0.3),
                max_tokens=data.get("max_tokens", 300),
                system_instruction=data.get("system_instruction"),
                target=data.get("target", "primary"),
                saved_key_id=data.get("saved_key_id"),
            )
            h._json(200, res)
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    if path == "/api/settings/telegram/test":
        data, err = h._read_json(max_bytes=16384)
        if err:
            return
        try:
            res = fm._test_telegram_connection(
                bot_token=data.get("bot_token", ""),
                chat_id=data.get("chat_id", ""),
                send_test_message=bool(data.get("send_test_message", True)),
            )
            h._json(200, res)
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    if path == "/api/settings/ai/models":
        data, err = h._read_json(max_bytes=16384)
        if err:
            return
        try:
            res = fm._fetch_provider_models(
                data.get("provider", "google"),
                api_key=data.get("api_key"),
                base_url=data.get("base_url"),
                saved_key_id=data.get("saved_key_id"),
                slot=data.get("slot"),
            )
            h._json(200, res)
        except Exception as e:
            h._json(400, {"error": str(e)})
        return

    data, err = h._read_json(max_bytes=8192)
    if err:
        return
    try:
        inv_id = str(data.get("id", "")).strip()
        if not inv_id:
            h._json(400, {"error": "investigation id is required"})
            return
        ok = fm._investigation_delete(inv_id)
        h._json(200, {"deleted": ok, "id": inv_id})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_commands_queue(h, fm):
    valid_key, key_info = fm._verify_api_key(h.headers, "write:actions")
    if not valid_key and not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    if not h.headers.get("Content-Type", "").startswith("application/json"):
        h._json(415, {"error": "Content-Type must be application/json"})
        return
    try:
        value = fm._read_command_body(h)
    except OverflowError:
        h._json(413, {"error": "command body too large"})
        return
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        h._json(400, {"error": str(exc)})
        return
    try:
        command = fm._validate_command(value)
    except (TypeError, ValueError) as exc:
        h._json(400, {"error": str(exc)})
        return
    if valid_key and key_info:
        command["by"] = f"agent:{key_info['name']}"
    aid = command["agent_id"]
    with _fleet_locks.STATE_LOCK:
        registered = aid in fm.FLEET_AGENT_POLL_TOKENS
    if not registered:
        h._json(404, {"error": "agent not enrolled"})
        return
    now_iso = datetime.now(fm.WITA).isoformat()
    with _fleet_locks.COMMANDS_LOCK:
        if aid not in fm.COMMANDS and len(fm.COMMANDS) >= fm.COMMANDS_MAX_AGENTS:
            h._json(429, {"error": "the agent queue is full"})
            return
        persisted = _fleet_soc.persist_queued_command(
            fm._db, {**command, "ts": now_iso}, now_iso=now_iso
        )
        q = fm.COMMANDS.setdefault(aid, [])
        q.append(persisted)
        del q[:-fm.COMMANDS_MAX]
    fm._record_audit(
        "command.queue",
        target=f"{aid}:{command['action']}",
        detail={"id": persisted["id"], "target": command["target"]},
        actor=command.get("by", "dashboard"),
        ip=h.client_address[0],
    )
    h._json(200, {"status": "queued", "agent_id": aid, "action": command["action"]})


def _post_commands_ack(h, fm):
    data, err = h._read_json(max_bytes=16384)
    if err:
        return
    try:
        aid = str(data.get("agent_id", "")).strip()
        if not fm._valid_agent_id(aid):
            h._json(400, {"error": "invalid agent_id"})
            return
        if not fm._is_agent_or_command_authorized(h.headers, aid):
            h._unauthorized()
            return
        cmd_id = str(data.get("id") or data.get("command_id") or "").strip()
        status_val = data.get("status", "")
        ok_val = data.get("ok")
        output_val = data.get("output") or data.get("detail") or data.get("error") or ""
        with _fleet_locks.COMMANDS_LOCK:
            updated, ack_err = _fleet_soc.ack_command(
                fm._db,
                agent_id=aid,
                cmd_id=cmd_id,
                status=status_val,
                ok=ok_val,
                output=output_val,
                in_memory_commands=fm.COMMANDS,
            )
        if ack_err or not updated:
            code = 404 if "not found" in str(ack_err) else 400
            h._json(code, {"error": ack_err or "could not acknowledge the command"})
            return
        if updated.get("status") == "succeeded":
            ack_action = str(updated.get("action") or "").strip().lower()
            ack_target = str(updated.get("target") or "").strip()
            if ack_action in ("quarantine", "sinkhole", "block_ip", "restore", "unquarantine", "unsinkhole", "unblock_ip") and ack_target:
                matched_keys = _fleet_soc.event_ids_for_target(fm._db, aid, ack_target)
                if matched_keys:
                    if ack_action in ("quarantine", "sinkhole", "block_ip"):
                        _fleet_soc.auto_sync_triage_if_unset(
                            fm._db,
                            matched_keys,
                            "contained",
                            note=f"Active Response {ack_action} succeeded",
                            updated_by=f"agent:{aid}",
                        )
                    elif ack_action in ("restore", "unquarantine", "unsinkhole", "unblock_ip"):
                        note_map = {
                            "restore": f"File restored by agent:{aid}",
                            "unquarantine": f"File restored by agent:{aid}",
                            "unsinkhole": f"Domain unsinkholed by agent:{aid}",
                            "unblock_ip": f"IP unblocked by agent:{aid}",
                        }
                        _fleet_soc.promote_contained_to_resolved(
                            fm._db,
                            matched_keys,
                            note=note_map.get(ack_action, f"Active Response {ack_action} succeeded"),
                            updated_by=f"agent:{aid}",
                        )
            if ack_action in ("restore", "unquarantine") and ack_target:
                _fleet_soc.remove_agent_quarantine_manifest(fm._db, aid, ack_target)
        fm._record_audit(
            "command.ack",
            target=f"{aid}:{updated.get('action', '')}",
            status="ok" if updated.get("status") == "succeeded" else "error",
            detail={"id": updated.get("id"), "status": updated.get("status"), "output": updated.get("output", "")[:240]},
            actor=f"agent:{aid}",
            role="agent",
            ip=h.client_address[0],
        )
        h._json(200, {"ok": True, "command": updated})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_external_ingest(h, source, fm):
    valid_key, key_info = fm._verify_api_key(h.headers, "write:investigations")
    if not valid_key and not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    j, err = h._read_json(max_bytes=131072)
    if err:
        return
    try:
        ev = _fleet_ingest.normalize_external_alert(source, j)
    except ValueError as exc:
        h._json(400, {"error": str(exc)})
        return
    try:
        with _fleet_locks.EVENTS_LOCK:
            fm.EVENTS.append(ev)
            del fm.EVENTS[:-fm.EVENTS_MAX]
        fm._event_store_insert(ev)
        actor = f"api_key:{key_info.get('name') or 'm2m'}" if valid_key and isinstance(key_info, dict) else f"ingest:{source}"
        fm._record_audit(
            f"ingest.{source}",
            target=f"{ev.get('agent_id', '-')}:{ev.get('rule_id', '-')}",
            status="ok",
            detail={
                "event_id": ev.get("id"),
                "severity": ev.get("severity"),
                "rule_desc": str(ev.get("rule_desc") or "")[:160],
                "mitre_ids": ev.get("mitre_ids", []),
            },
            actor=actor,
            role="integration",
            ip=h.client_address[0],
        )
        h._json(201, {"ok": True, "source": source, "event": ev})
    except Exception as exc:
        h._json(500, {"error": str(exc)})


def _post_triage(h, fm):
    valid_key, key_info = fm._verify_api_key(h.headers, "write:actions")
    if not valid_key:
        valid_key, key_info = fm._verify_api_key(h.headers, "write:investigations")
    if not valid_key and not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    data, err = h._read_json(max_bytes=32768)
    if err:
        return
    try:
        keys = data.get("event_keys") or data.get("event_key")
        status_val = data.get("status", "")
        assignee = data["assignee"] if "assignee" in data else None
        note = data["note"] if "note" in data else None
        actor = (
            f"api_key:{key_info['name']}"
            if valid_key and key_info
            else str(data.get("updated_by") or data.get("actor") or "analyst")
        )
        res = _fleet_soc.upsert_triage(
            fm._db,
            event_keys=keys,
            status=status_val,
            assignee=assignee,
            note=note,
            updated_by=actor,
        )
        effective_assignee = res["items"][0]["assignee"] if res.get("items") else (assignee or "")
        fm._record_audit(
            "triage.update",
            target=str(keys)[:120],
            detail={"status": status_val, "updated": res["updated"], "assignee": effective_assignee},
            actor=actor,
            ip=h.client_address[0],
        )
        h._json(200, res)
    except ValueError as ve:
        h._json(400, {"error": str(ve)})
    except Exception as e:
        h._json(500, {"error": str(e)})


def _execute_hitl_resolution(fm, payload, client_ip, audit_action="hitl.resolve"):
    actor = str(payload.get("by") or "dashboard-analyst").strip() or "dashboard-analyst"
    code, resolved = _fleet_soc.resolve_hitl_decision(payload)
    ar_dispatched = None
    if code == 200 and isinstance(resolved, dict) and resolved.get("ok") and not resolved.get("duplicate"):
        r_action = str(resolved.get("action") or payload["action"]).lower()
        raw_aid = str(resolved.get("agent_id") or payload["agent_id"]).strip()
        r_aid = raw_aid.zfill(3) if raw_aid.isdigit() else raw_aid
        r_path = str(resolved.get("filepath") or "").strip()
        r_hash = str(resolved.get("hash") or payload["hash"]).strip().lower()
        if r_action in ("quarantine", "sinkhole") and r_aid and r_path:
            cmd_target = _extract_sinkhole_domain(r_path) if r_action == "sinkhole" else r_path
            with _fleet_locks.STATE_LOCK:
                is_rust = r_aid in fm.FLEET_AGENT_POLL_TOKENS
            if is_rust and cmd_target:
                try:
                    cmd_obj = fm._validate_command(
                        {"agent_id": r_aid, "action": r_action, "target": cmd_target, "by": f"hitl:{actor}"}
                    )
                    now_iso = datetime.now(fm.WITA).isoformat()
                    with _fleet_locks.COMMANDS_LOCK:
                        persisted = _fleet_soc.persist_queued_command(
                            fm._db, {**cmd_obj, "ts": now_iso}, now_iso=now_iso
                        )
                        q = fm.COMMANDS.setdefault(r_aid, [])
                        q.append(persisted)
                        del q[:-fm.COMMANDS_MAX]
                    ar_dispatched = {
                        "channel": "rust_command_queue",
                        "command_id": persisted["id"],
                        "agent_id": r_aid,
                        "action": r_action,
                        "target": cmd_target,
                    }
                except Exception as cmd_exc:
                    ar_dispatched = {"channel": "rust_command_queue", "error": str(cmd_exc)}
        triage_st = (
            "contained"
            if r_action in ("quarantine", "sinkhole")
            else "false_positive"
            if r_action == "false_positive"
            else "investigating"
        )
        if r_aid or r_hash:
            try:
                _fleet_soc.sync_decision_triage(
                    fm._db,
                    agent_id=r_aid,
                    event_hash=r_hash,
                    target=r_path,
                    triage_status=triage_st,
                    note=payload.get("note") or f"HITL resolved: {r_action}",
                    updated_by=actor,
                    force_upsert=True,
                )
            except Exception as triage_exc:
                print(f"hitl resolve triage sync error: {triage_exc}", flush=True)
        fm._record_audit(
            audit_action,
            target=f"{r_aid}:{r_hash[:16]}",
            detail={"action": r_action, "filepath": r_path, "ar_dispatched": ar_dispatched},
            actor=actor,
            ip=client_ip,
        )
    return code, resolved, ar_dispatched


def _post_hitl_resolve(h, fm):
    valid_key, key_info = fm._verify_api_key(h.headers, "write:actions")
    if not valid_key and not fm._bearer_matches(h.headers, fm.FLEET_COMMAND_TOKEN):
        h._unauthorized()
        return
    data, err = h._read_json(max_bytes=16384)
    if err:
        return
    try:
        actor = (
            f"api_key:{key_info['name']}"
            if valid_key and key_info
            else str(data.get("by") or data.get("actor") or "dashboard-analyst")
        )
        payload = {
            "did": str(data.get("did") or "").strip(),
            "hash": str(data.get("hash") or "").strip(),
            "agent_id": str(data.get("agent_id") or "").strip(),
            "action": str(data.get("action") or "").strip().lower(),
            "by": actor,
            "note": str(data.get("note") or "").strip()[:512],
            "dst": True,
        }
        code, resolved, ar_dispatched = _execute_hitl_resolution(
            fm, payload, h.client_address[0], audit_action="hitl.resolve"
        )
        h._json(code, {"ok": code == 200, "resolved": resolved, "ar_dispatched": ar_dispatched})
    except Exception as e:
        h._json(400, {"error": str(e)})


def _post_slack_interact(h, fm):
    """Receive Slack interactive Block Kit HITL callbacks with fail-closed HMAC-SHA256 verification."""
    try:
        raw_len = int(h.headers.get("Content-Length", "0"))
    except ValueError:
        h._json(400, {"error": "invalid Content-Length"})
        return
    if raw_len < 0:
        h._json(400, {"error": "invalid Content-Length"})
        return
    if raw_len > 65536:
        h._json(413, {"error": "payload too large"})
        return
    raw_body = h.rfile.read(raw_len) if raw_len else b""

    notif_cfg = fm._resolve_runtime_notifications_config()
    signing_secret = str((notif_cfg.get("slack") or {}).get("signing_secret") or "").strip()
    ok_sig, sig_err = _fleet_notif.verify_slack_signature(
        raw_body,
        h.headers.get("X-Slack-Request-Timestamp", ""),
        h.headers.get("X-Slack-Signature", ""),
        signing_secret,
    )
    if not ok_sig:
        h._json(401, {"error": sig_err or "unauthorized"})
        return

    try:
        interaction = _fleet_notif.parse_slack_interaction(raw_body)
        payload = {
            "did": interaction["did"],
            "hash": interaction["hash"],
            "agent_id": interaction["agent_id"],
            "action": interaction["action"],
            "by": interaction["by"],
            "note": f"Resolved via Slack interactive HITL ({interaction['by']})",
            "dst": True,
        }
        code, resolved, ar_dispatched = _execute_hitl_resolution(
            fm, payload, h.client_address[0], audit_action="hitl.resolve.slack"
        )
        if code != 200 or not isinstance(resolved, dict) or not resolved.get("ok"):
            err_msg = (resolved or {}).get("error") if isinstance(resolved, dict) else "HITL resolution failed"
            h._json(
                200,
                {
                    "response_type": "ephemeral",
                    "replace_original": False,
                    "text": f"str8 HITL error: {err_msg}",
                },
            )
            return
        resp_body = _fleet_notif.build_slack_resolution_response(
            action=str(resolved.get("action") or interaction["action"]),
            actor=interaction["by"],
            target=str(resolved.get("filepath") or ""),
            duplicate=bool(resolved.get("duplicate")),
            ar_dispatched=ar_dispatched,
        )
        h._json(200, resp_body)
    except ValueError as ve:
        h._json(400, {"error": str(ve)})
    except Exception as e:
        h._json(500, {"error": str(e)})


def _post_agent_webhook_relay(h, path, fm):
    data, err = h._read_json(max_bytes=262144)
    if err:
        return
    agent_obj = data.get("agent") if isinstance(data.get("agent"), dict) else {}
    aid = str(data.get("agent_id") or agent_obj.get("id") or "").strip()
    if not fm._is_agent_or_command_authorized(h.headers, aid):
        h._unauthorized()
        return
    cmd_line, parent_img, parent_cmd, chain_img, chain_rule = _extract_chain_fields(data)
    if cmd_line or parent_img or parent_cmd:
        _cache_chain_context(fm, aid, chain_rule, chain_img, cmd_line, parent_img, parent_cmd)
    hook_slug = "wazuh-phishing" if path.endswith("/phishing") else "wazuh-alert"
    explicit_engine = (
        os.environ.get("ORCHESTRATOR_ENGINE", "").strip().lower()
    )
    soar_flow_base = (
        getattr(fm, "SOAR_FLOW_BASE_URL", None)
        or os.environ.get("SOAR_FLOW_BASE_URL", "").strip()
    )
    if explicit_engine == "n8n":
        use_soar_flow = False
    elif explicit_engine == "soar-flow":
        use_soar_flow = True
        if not soar_flow_base:
            soar_flow_base = "http://127.0.0.1:7700"
    else:
        use_soar_flow = bool(soar_flow_base)
    orchestrator_base = (
        (soar_flow_base if use_soar_flow else "")
        or getattr(fm, "N8N_WEBHOOK_BASE", None)
        or os.environ.get("N8N_WEBHOOK_BASE", "").strip()
        or "http://127.0.0.1:5678"
    ).rstrip("/")
    target_url = f"{orchestrator_base}/webhook/{hook_slug}"
    fwd_headers = {"Content-Type": "application/json"}
    if use_soar_flow:
        wh_secret = (
            os.environ.get("SOAR_WEBHOOK_SECRET", "").strip()
            or os.environ.get("N8N_WEBHOOK_SECRET", "").strip()
        )
    else:
        wh_secret = os.environ.get("N8N_WEBHOOK_SECRET", "").strip()
    if wh_secret:
        fwd_headers["X-SOAR-Webhook-Secret"] = wh_secret
    req = urllib.request.Request(
        target_url,
        data=json.dumps(data).encode("utf-8"),
        headers=fwd_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read()
            try:
                parsed_resp = json.loads(resp_body.decode("utf-8")) if resp_body else {"ok": True}
            except Exception:
                parsed_resp = {"ok": True, "upstream_status": resp.status}
            h._json(resp.status, parsed_resp if isinstance(parsed_resp, dict) else {"ok": True, "result": parsed_resp})
    except urllib.error.HTTPError as he:
        err_txt = ""
        try:
            err_txt = he.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        h._json(he.code if 400 <= he.code < 600 else 502, {"error": err_txt or str(he)})
    except Exception as e:
        h._json(502, {"error": f"orchestrator webhook relay failed: {e}"})
