"""Multi-channel alert notifications and Slack Block Kit HITL integration.

Pure Python stdlib implementation supporting:
- Slack (Incoming Webhook + Block Kit interactive Approve/Ack/False-Positive buttons + HMAC-SHA256 callback verification)
- Discord (Webhook Embeds)
- Microsoft Teams (Adaptive Card Webhook)
- PagerDuty (Events API v2)
- Generic Signed Webhook (JSON + optional X-Str8-Signature HMAC-SHA256)
"""

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from . import security as _fleet_sec

SUPPORTED_CHANNELS = ("slack", "discord", "teams", "pagerduty", "webhook")
SLACK_ALLOWED_ACTIONS = ("quarantine", "sinkhole", "false_positive", "acknowledged")
SLACK_REPLAY_WINDOW_SECS = 300

SEVERITY_RANK = {
    "INFO": 10,
    "UNVERIFIED": 20,
    "MEDIUM": 30,
    "HIGH": 40,
    "CRITICAL": 50,
}

DISCORD_SEVERITY_COLOR = {
    "CRITICAL": 0xDC2626,
    "HIGH": 0xEA580C,
    "MEDIUM": 0xD97706,
    "UNVERIFIED": 0x6366F1,
    "INFO": 0x475569,
}

PAGERDUTY_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "error",
    "MEDIUM": "warning",
    "UNVERIFIED": "warning",
    "INFO": "info",
}

DEFAULT_NOTIFICATIONS_CONFIG = {
    "slack": {
        "enabled": False,
        "webhook_url": "",
        "signing_secret": "",
        "min_severity": "MEDIUM",
        "interactive_hitl": True,
    },
    "discord": {
        "enabled": False,
        "webhook_url": "",
        "min_severity": "MEDIUM",
    },
    "teams": {
        "enabled": False,
        "webhook_url": "",
        "min_severity": "MEDIUM",
    },
    "pagerduty": {
        "enabled": False,
        "routing_key": "",
        "api_url": "https://events.pagerduty.com/v2/enqueue",
        "min_severity": "HIGH",
    },
    "webhook": {
        "enabled": False,
        "url": "",
        "hmac_secret": "",
        "min_severity": "MEDIUM",
    },
}


def normalize_severity(value, default="MEDIUM"):
    norm = str(value or "").strip().upper()
    return norm if norm in SEVERITY_RANK else default


def severity_meets_threshold(alert_severity, min_severity):
    return SEVERITY_RANK.get(normalize_severity(alert_severity, "INFO"), 10) >= SEVERITY_RANK.get(
        normalize_severity(min_severity, "MEDIUM"), 30
    )


def merge_notifications_defaults(raw):
    base = json.loads(json.dumps(DEFAULT_NOTIFICATIONS_CONFIG))
    if not isinstance(raw, dict):
        return base
    for ch in SUPPORTED_CHANNELS:
        src = raw.get(ch)
        if not isinstance(src, dict):
            continue
        dst = base[ch]
        if "enabled" in src:
            dst["enabled"] = bool(src["enabled"])
        if "min_severity" in src:
            dst["min_severity"] = normalize_severity(src["min_severity"], dst["min_severity"])
        if ch == "slack":
            if "interactive_hitl" in src:
                dst["interactive_hitl"] = bool(src["interactive_hitl"])
            for k in ("webhook_url", "signing_secret"):
                if k in src and src[k] is not None:
                    dst[k] = str(src[k]).strip()
        elif ch in ("discord", "teams"):
            if "webhook_url" in src and src["webhook_url"] is not None:
                dst["webhook_url"] = str(src["webhook_url"]).strip()
        elif ch == "pagerduty":
            for k in ("routing_key", "api_url"):
                if k in src and src[k] is not None:
                    dst[k] = str(src[k]).strip() or dst[k]
        elif ch == "webhook":
            for k in ("url", "hmac_secret"):
                if k in src and src[k] is not None:
                    dst[k] = str(src[k]).strip()
    return base


def resolve_runtime_notifications_config(stored):
    cfg = merge_notifications_defaults(stored)

    env_slack_url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    env_slack_secret = os.environ.get("SLACK_SIGNING_SECRET", "").strip()
    if not cfg["slack"]["webhook_url"] and env_slack_url:
        cfg["slack"]["webhook_url"] = env_slack_url
        if not (isinstance(stored, dict) and isinstance(stored.get("slack"), dict) and "enabled" in stored["slack"]):
            cfg["slack"]["enabled"] = True
    if not cfg["slack"]["signing_secret"] and env_slack_secret:
        cfg["slack"]["signing_secret"] = env_slack_secret

    env_discord_url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if not cfg["discord"]["webhook_url"] and env_discord_url:
        cfg["discord"]["webhook_url"] = env_discord_url
        if not (isinstance(stored, dict) and isinstance(stored.get("discord"), dict) and "enabled" in stored["discord"]):
            cfg["discord"]["enabled"] = True

    env_teams_url = os.environ.get("TEAMS_WEBHOOK_URL", "").strip()
    if not cfg["teams"]["webhook_url"] and env_teams_url:
        cfg["teams"]["webhook_url"] = env_teams_url
        if not (isinstance(stored, dict) and isinstance(stored.get("teams"), dict) and "enabled" in stored["teams"]):
            cfg["teams"]["enabled"] = True

    env_pd_key = os.environ.get("PAGERDUTY_ROUTING_KEY", "").strip()
    if not cfg["pagerduty"]["routing_key"] and env_pd_key:
        cfg["pagerduty"]["routing_key"] = env_pd_key
        if not (isinstance(stored, dict) and isinstance(stored.get("pagerduty"), dict) and "enabled" in stored["pagerduty"]):
            cfg["pagerduty"]["enabled"] = True

    env_wh_url = os.environ.get("GENERIC_WEBHOOK_URL", "").strip()
    env_wh_secret = os.environ.get("GENERIC_WEBHOOK_SECRET", "").strip()
    if not cfg["webhook"]["url"] and env_wh_url:
        cfg["webhook"]["url"] = env_wh_url
        if not (isinstance(stored, dict) and isinstance(stored.get("webhook"), dict) and "enabled" in stored["webhook"]):
            cfg["webhook"]["enabled"] = True
    if not cfg["webhook"]["hmac_secret"] and env_wh_secret:
        cfg["webhook"]["hmac_secret"] = env_wh_secret

    return cfg


def normalize_alert_payload(alert):
    src = alert if isinstance(alert, dict) else {}
    sev = normalize_severity(src.get("severity"), "MEDIUM")
    action_kind = str(src.get("action_kind") or "quarantine").strip().lower()
    if action_kind not in ("quarantine", "sinkhole"):
        action_kind = "quarantine"
    return {
        "title": str(src.get("title") or f"str8 {sev} Security Alert").strip()[:200],
        "severity": sev,
        "agent_id": str(src.get("agent_id") or "-").strip()[:64],
        "agent_name": str(src.get("agent_name") or src.get("agent") or "-").strip()[:128],
        "target": str(src.get("target") or src.get("filepath") or src.get("path") or src.get("url") or "-").strip()[:512],
        "hash": str(src.get("hash") or "").strip().lower()[:128],
        "did": str(src.get("did") or "").strip().lower()[:64],
        "rule_id": str(src.get("rule_id") or "").strip()[:32],
        "tier": str(src.get("tier") or "").strip()[:32],
        "status": str(src.get("status") or "alerted").strip()[:64],
        "summary": str(src.get("summary") or src.get("ai") or "").strip()[:1200],
        "hitl": bool(src.get("hitl")) and sev != "INFO",
        "action_kind": action_kind,
        "ts": str(src.get("ts") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")).strip()[:64],
    }


def format_slack_payload(alert, interactive_hitl=True):
    a = normalize_alert_payload(alert)
    header_txt = f"[{a['severity']}] {a['title']}"[:150]
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": header_txt, "emoji": False}},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Agent:*\n`{a['agent_id']}` ({a['agent_name']})"},
                {"type": "mrkdwn", "text": f"*Severity / Status:*\n`{a['severity']}` / `{a['status']}`"},
                {"type": "mrkdwn", "text": f"*Target:*\n`{a['target'][:180]}`"},
                {"type": "mrkdwn", "text": f"*Rule / Tier:*\n`{a['rule_id'] or '-'}` / `{a['tier'] or '-'}`"},
            ],
        },
    ]
    if a["hash"]:
        blocks.append(
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"SHA-256 / Key: `{a['hash'][:64]}` | Timestamp: `{a['ts']}`"}],
            }
        )
    if a["summary"]:
        blocks.append(
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Analyst Summary:*\n{a['summary'][:900]}"}}
        )

    if interactive_hitl and a["hitl"] and (a["did"] or a["hash"]):
        primary_act = a["action_kind"]
        primary_label = "Approve Sinkhole" if primary_act == "sinkhole" else "Approve Quarantine"

        def _val(act):
            return json.dumps(
                {
                    "did": a["did"],
                    "hash": a["hash"][:64],
                    "agent_id": a["agent_id"],
                    "action": act,
                },
                separators=(",", ":"),
            )

        blocks.append(
            {
                "type": "actions",
                "block_id": f"str8_hitl_{a['did'] or a['hash'][:16]}",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": primary_label, "emoji": False},
                        "style": "danger",
                        "action_id": f"str8_hitl_{primary_act}",
                        "value": _val(primary_act),
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Acknowledge", "emoji": False},
                        "action_id": "str8_hitl_acknowledged",
                        "value": _val("acknowledged"),
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "False Positive", "emoji": False},
                        "action_id": "str8_hitl_false_positive",
                        "value": _val("false_positive"),
                    },
                ],
            }
        )

    return {
        "text": f"[{a['severity']}] {a['title']} on {a['agent_name']} ({a['agent_id']}): {a['target']}",
        "blocks": blocks,
    }


def format_discord_payload(alert):
    a = normalize_alert_payload(alert)
    fields = [
        {"name": "Agent", "value": f"`{a['agent_id']}` ({a['agent_name']})", "inline": True},
        {"name": "Severity", "value": f"`{a['severity']}`", "inline": True},
        {"name": "Status", "value": f"`{a['status']}`", "inline": True},
        {"name": "Target", "value": f"`{a['target'][:240]}`", "inline": False},
    ]
    if a["hash"]:
        fields.append({"name": "Hash / Key", "value": f"`{a['hash'][:64]}`", "inline": False})
    if a["did"]:
        fields.append({"name": "HITL Decision ID", "value": f"`{a['did']}`", "inline": True})
    return {
        "username": "str8 SOAR",
        "embeds": [
            {
                "title": f"[{a['severity']}] {a['title']}"[:256],
                "description": a["summary"][:1000] if a["summary"] else "Security alert generated by str8 SOAR.",
                "color": DISCORD_SEVERITY_COLOR.get(a["severity"], 0x475569),
                "fields": fields,
                "timestamp": a["ts"],
                "footer": {"text": f"str8 SOAR | Rule {a['rule_id'] or '-'} | Tier {a['tier'] or '-'}"},
            }
        ],
    }


def format_teams_payload(alert):
    a = normalize_alert_payload(alert)
    facts = [
        {"title": "Severity", "value": a["severity"]},
        {"title": "Agent", "value": f"{a['agent_id']} ({a['agent_name']})"},
        {"title": "Status", "value": a["status"]},
        {"title": "Target", "value": a["target"][:240]},
        {"title": "Rule / Tier", "value": f"{a['rule_id'] or '-'} / {a['tier'] or '-'}"},
    ]
    if a["hash"]:
        facts.append({"title": "Hash", "value": a["hash"][:64]})
    if a["did"]:
        facts.append({"title": "HITL ID", "value": a["did"]})

    body = [
        {
            "type": "TextBlock",
            "size": "Medium",
            "weight": "Bolder",
            "text": f"[{a['severity']}] {a['title']}",
            "wrap": True,
        },
        {"type": "FactSet", "facts": facts},
    ]
    if a["summary"]:
        body.append({"type": "TextBlock", "text": a["summary"][:1000], "wrap": True})

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body,
                },
            }
        ],
    }


def format_pagerduty_payload(alert, routing_key):
    a = normalize_alert_payload(alert)
    dedup_raw = f"str8:{a['agent_id']}:{a['did'] or a['hash'] or a['target']}"
    dedup_key = hashlib.sha256(dedup_raw.encode("utf-8")).hexdigest()[:48]
    return {
        "routing_key": str(routing_key or "").strip(),
        "event_action": "trigger",
        "dedup_key": dedup_key,
        "payload": {
            "summary": f"[{a['severity']}] {a['title']} ({a['agent_name']} / {a['target']})"[:1024],
            "source": f"str8-agent-{a['agent_id']}",
            "severity": PAGERDUTY_SEVERITY_MAP.get(a["severity"], "warning"),
            "timestamp": a["ts"],
            "component": "str8-soar",
            "custom_details": {
                "agent_id": a["agent_id"],
                "agent_name": a["agent_name"],
                "target": a["target"],
                "hash": a["hash"],
                "did": a["did"],
                "rule_id": a["rule_id"],
                "tier": a["tier"],
                "status": a["status"],
                "summary": a["summary"],
            },
        },
    }


def format_generic_webhook_payload(alert):
    a = normalize_alert_payload(alert)
    return {
        "schema_version": "1.0",
        "event_type": "str8.alert",
        "alert": a,
    }


def sign_webhook_body(body_bytes, secret):
    if not secret:
        return ""
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_slack_signature(raw_body, timestamp_header, signature_header, signing_secret, now=None):
    """Verify Slack X-Slack-Signature (v0 HMAC-SHA256) with 5-minute replay protection."""
    secret = str(signing_secret or "").strip()
    if not secret:
        return False, "Slack signing_secret is not configured"
    ts_str = str(timestamp_header or "").strip()
    sig_str = str(signature_header or "").strip()
    if not ts_str or not sig_str:
        return False, "Missing Slack signature headers"
    try:
        ts_val = int(ts_str)
    except ValueError:
        return False, "Invalid Slack request timestamp"
    cur_ts = int(time.time() if now is None else now)
    if abs(cur_ts - ts_val) > SLACK_REPLAY_WINDOW_SECS:
        return False, "Slack request timestamp outside replay window"

    body_text = raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body)
    basestring = f"v0:{ts_str}:{body_text}".encode("utf-8")
    expected = "v0=" + hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig_str):
        return False, "Slack signature mismatch"
    return True, None


def parse_slack_interaction(raw_body):
    """Parse Slack interactive block_actions payload (form-encoded `payload=...` or JSON)."""
    text = raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body)
    trimmed = text.strip()
    if not trimmed:
        raise ValueError("Empty Slack interaction body")
    if trimmed.startswith("{"):
        payload = json.loads(trimmed)
    else:
        qs = urllib.parse.parse_qs(trimmed, keep_blank_values=False)
        raw_payload = (qs.get("payload") or [""])[0]
        if not raw_payload:
            raise ValueError("Missing Slack form payload field")
        payload = json.loads(raw_payload)
    if not isinstance(payload, dict):
        raise ValueError("Slack interaction payload must be a JSON object")

    actions = payload.get("actions")
    if not isinstance(actions, list) or not actions:
        raise ValueError("Slack interaction contains no actions")
    first = actions[0] if isinstance(actions[0], dict) else {}
    action_id = str(first.get("action_id") or "").strip()
    raw_val = first.get("value") or "{}"
    try:
        val_obj = json.loads(raw_val) if isinstance(raw_val, str) else dict(raw_val)
    except Exception as exc:
        raise ValueError("Invalid Slack button value JSON") from exc

    action = str(val_obj.get("action") or "").strip().lower()
    if not action and action_id.startswith("str8_hitl_"):
        action = action_id[len("str8_hitl_"):].strip().lower()
    if action not in SLACK_ALLOWED_ACTIONS:
        raise ValueError(f"Unsupported Slack HITL action: {action or action_id}")

    user_obj = payload.get("user") if isinstance(payload.get("user"), dict) else {}
    username = str(user_obj.get("username") or user_obj.get("name") or user_obj.get("id") or "analyst").strip()[:80]
    return {
        "did": str(val_obj.get("did") or "").strip().lower(),
        "hash": str(val_obj.get("hash") or "").strip().lower(),
        "agent_id": str(val_obj.get("agent_id") or "").strip(),
        "action": action,
        "by": f"slack:{username}",
        "response_url": str(payload.get("response_url") or "").strip(),
    }


def build_slack_resolution_response(action, actor, target="", duplicate=False, ar_dispatched=None):
    status_line = (
        f"Already resolved earlier for `{target or '-'}`."
        if duplicate
        else f"Decision recorded: `{action}` by `{actor}` for `{target or '-'}`."
    )
    if isinstance(ar_dispatched, dict):
        if ar_dispatched.get("command_id"):
            status_line += f" Active Response queued (`{ar_dispatched['command_id']}`)."
        elif ar_dispatched.get("error"):
            status_line += f" Active Response note: {ar_dispatched['error']}."
    return {
        "response_type": "in_channel",
        "replace_original": True,
        "text": status_line,
        "blocks": [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*str8 HITL Decision Resolved*\n{status_line}"},
            }
        ],
    }


def url_origin(url):
    """Return normalized (scheme, hostname, port) tuple for an HTTP(S) URL, or None."""
    raw = str(url or "").strip()
    if not raw:
        return None
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme not in ("http", "https") or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _post_json(url, payload, extra_headers=None, timeout=10, resolve_dns=True):
    safe_url = _fleet_sec.validate_outbound_url(url, resolve_dns=resolve_dns)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "str8-soar/2.1",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(safe_url, data=raw, headers=headers, method="POST")
    with _fleet_sec.urlopen_validated(req, timeout=timeout, allow_redirects=False, resolve_dns=resolve_dns) as resp:
        resp_body = resp.read().decode("utf-8", errors="replace")[:300]
        return resp.status, resp_body


def send_channel_alert(channel, channel_cfg, alert, timeout=10, resolve_dns=True):
    ch = str(channel or "").strip().lower()
    if ch not in SUPPORTED_CHANNELS:
        raise ValueError(f"Unsupported notification channel: {ch}")
    cfg = channel_cfg if isinstance(channel_cfg, dict) else {}

    if ch == "slack":
        url = str(cfg.get("webhook_url") or "").strip()
        if not url:
            raise ValueError("Slack webhook_url is not configured")
        payload = format_slack_payload(alert, interactive_hitl=bool(cfg.get("interactive_hitl", True)))
        status, body = _post_json(url, payload, timeout=timeout, resolve_dns=resolve_dns)
        return {"channel": ch, "ok": 200 <= status < 300, "status": status, "response": body}

    if ch == "discord":
        url = str(cfg.get("webhook_url") or "").strip()
        if not url:
            raise ValueError("Discord webhook_url is not configured")
        payload = format_discord_payload(alert)
        status, body = _post_json(url, payload, timeout=timeout, resolve_dns=resolve_dns)
        return {"channel": ch, "ok": 200 <= status < 300, "status": status, "response": body}

    if ch == "teams":
        url = str(cfg.get("webhook_url") or "").strip()
        if not url:
            raise ValueError("Teams webhook_url is not configured")
        payload = format_teams_payload(alert)
        status, body = _post_json(url, payload, timeout=timeout, resolve_dns=resolve_dns)
        return {"channel": ch, "ok": 200 <= status < 300, "status": status, "response": body}

    if ch == "pagerduty":
        routing_key = str(cfg.get("routing_key") or "").strip()
        api_url = str(cfg.get("api_url") or "https://events.pagerduty.com/v2/enqueue").strip()
        if not routing_key:
            raise ValueError("PagerDuty routing_key is not configured")
        payload = format_pagerduty_payload(alert, routing_key)
        status, body = _post_json(api_url, payload, timeout=timeout, resolve_dns=resolve_dns)
        return {"channel": ch, "ok": 200 <= status < 300, "status": status, "response": body}

    # Generic signed webhook
    url = str(cfg.get("url") or "").strip()
    if not url:
        raise ValueError("Generic webhook url is not configured")
    payload = format_generic_webhook_payload(alert)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    extra_headers = {}
    hmac_secret = str(cfg.get("hmac_secret") or "").strip()
    if hmac_secret:
        extra_headers["X-Str8-Signature"] = sign_webhook_body(raw, hmac_secret)
    safe_url = _fleet_sec.validate_outbound_url(url, resolve_dns=resolve_dns)
    headers = {"Content-Type": "application/json", "User-Agent": "str8-soar/2.1", **extra_headers}
    req = urllib.request.Request(safe_url, data=raw, headers=headers, method="POST")
    with _fleet_sec.urlopen_validated(req, timeout=timeout, allow_redirects=False, resolve_dns=resolve_dns) as resp:
        resp_body = resp.read().decode("utf-8", errors="replace")[:300]
        return {"channel": ch, "ok": 200 <= resp.status < 300, "status": resp.status, "response": resp_body}


def dispatch_alert(notifications_cfg, alert, channels=None, timeout=10, resolve_dns=True):
    """Fan out an alert across enabled notification channels matching severity threshold."""
    cfg = resolve_runtime_notifications_config(notifications_cfg)
    norm_alert = normalize_alert_payload(alert)
    requested = [str(c).strip().lower() for c in (channels or SUPPORTED_CHANNELS) if str(c).strip()]

    results = []
    sent = 0
    failed = 0
    skipped = 0
    for ch in requested:
        if ch not in SUPPORTED_CHANNELS:
            results.append({"channel": ch, "ok": False, "skipped": True, "error": "unsupported channel"})
            skipped += 1
            continue
        ch_cfg = cfg.get(ch) or {}
        if not ch_cfg.get("enabled"):
            results.append({"channel": ch, "ok": False, "skipped": True, "reason": "disabled"})
            skipped += 1
            continue
        if not severity_meets_threshold(norm_alert["severity"], ch_cfg.get("min_severity", "MEDIUM")):
            results.append({"channel": ch, "ok": False, "skipped": True, "reason": "below_min_severity"})
            skipped += 1
            continue
        try:
            res = send_channel_alert(ch, ch_cfg, norm_alert, timeout=timeout, resolve_dns=resolve_dns)
            results.append(res)
            if res.get("ok"):
                sent += 1
            else:
                failed += 1
        except Exception as exc:
            results.append({"channel": ch, "ok": False, "error": str(exc)})
            failed += 1

    return {
        "ok": failed == 0,
        "sent": sent,
        "failed": failed,
        "skipped": skipped,
        "results": results,
    }
