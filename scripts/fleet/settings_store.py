"""Encrypted dynamic AI and Threat Intelligence settings persistence."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
import urllib.error
import urllib.request

from . import ai_providers as _fleet_ai
from . import notifications as _fleet_notif
from . import security as _fleet_sec

WITA = timezone(timedelta(hours=8))

DEFAULT_TELEGRAM_CONFIG = {
    "enabled": False,
    "bot_token": "",
    "chat_id": "",
    "allowed_chat_ids": "",
    "allowed_user_ids": "",
}

DEFAULT_THREAT_INTEL_CONFIG = {
    "consensus_mode": "ensemble",
    "sources": {
        "virustotal": {
            "enabled": True,
            "min_engines_high": 2,
            "min_engines_critical": 10,
            "api_key": "",
        },
        "malwarebazaar": {
            "enabled": True,
            "auto_escalate": True,
            "api_key": "",
        },
        "alienvault_otx": {
            "enabled": True,
            "min_pulses": 1,
            "api_key": "",
        },
        "misp": {
            "enabled": True,
            "sync_osint": True,
        },
    },
    "cache_ttl": {
        "malicious_days": 7,
        "clean_hours": 24,
        "unknown_hours": 6,
    },
}


def mask_secret(val):
    if not val or not isinstance(val, str):
        return ""
    val = val.strip()
    if len(val) <= 8:
        return "••••••••"
    return f"{val[:4]}••••••••{val[-4:]}"


def init_default_settings(conn, default_ai_config=_fleet_ai.DEFAULT_AI_CONFIG, default_ti_config=DEFAULT_THREAT_INTEL_CONFIG):
    try:
        now_iso = datetime.now(WITA).isoformat()
        row_ai = conn.execute("SELECT key FROM system_settings WHERE key = 'ai_config'").fetchone()
        if not row_ai:
            conn.execute(
                "INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)",
                ("ai_config", json.dumps(default_ai_config), now_iso, "system_init"),
            )
        row_ti = conn.execute("SELECT key FROM system_settings WHERE key = 'threat_intel_config'").fetchone()
        if not row_ti:
            conn.execute(
                "INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)",
                ("threat_intel_config", json.dumps(default_ti_config), now_iso, "system_init"),
            )
        row_tg = conn.execute("SELECT key FROM system_settings WHERE key = 'telegram_config'").fetchone()
        if not row_tg:
            conn.execute(
                "INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)",
                ("telegram_config", json.dumps(DEFAULT_TELEGRAM_CONFIG), now_iso, "system_init"),
            )
        row_notif = conn.execute("SELECT key FROM system_settings WHERE key = 'notification_channels_config'").fetchone()
        if not row_notif:
            conn.execute(
                "INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)",
                ("notification_channels_config", json.dumps(_fleet_notif.DEFAULT_NOTIFICATIONS_CONFIG), now_iso, "system_init"),
            )
    except Exception as e:
        print(f"init_default_settings error: {e}", flush=True)


def transform_settings_secrets(key, value, fn):
    if not isinstance(value, dict):
        return value
    copied = json.loads(json.dumps(value))
    if key == "ai_config":
        for f in ("api_key", "fallback_api_key"):
            if copied.get(f):
                copied[f] = fn(copied[f])
        for item in copied.get("saved_api_keys") or []:
            if isinstance(item, dict) and item.get("api_key"):
                item["api_key"] = fn(item["api_key"])
    elif key == "threat_intel_config":
        sources = copied.get("sources")
        if isinstance(sources, dict):
            for sval in sources.values():
                if isinstance(sval, dict) and sval.get("api_key"):
                    sval["api_key"] = fn(sval["api_key"])
    elif key == "telegram_config":
        if copied.get("bot_token"):
            copied["bot_token"] = fn(copied["bot_token"])
    elif key == "notification_channels_config":
        for ch, secret_fields in (
            ("slack", ("webhook_url", "signing_secret")),
            ("discord", ("webhook_url",)),
            ("teams", ("webhook_url",)),
            ("pagerduty", ("routing_key",)),
            ("webhook", ("hmac_secret",)),
        ):
            ch_obj = copied.get(ch)
            if isinstance(ch_obj, dict):
                for sf in secret_fields:
                    if ch_obj.get(sf):
                        ch_obj[sf] = fn(ch_obj[sf])
    return copied


def get_system_setting(db_fn, key, default=None):
    try:
        with closing(db_fn()) as conn:
            row = conn.execute("SELECT value FROM system_settings WHERE key = ?", (key,)).fetchone()
            if row:
                parsed = json.loads(row[0])
                return transform_settings_secrets(key, parsed, _fleet_sec.decrypt_secret)
    except Exception as e:
        print(f"get_system_setting error ({key}): {e}", flush=True)
    return default


def set_system_setting(db_fn, key, value, updated_by="admin"):
    now_iso = datetime.now(WITA).isoformat()
    secured = transform_settings_secrets(key, value, _fleet_sec.encrypt_secret)
    val_str = json.dumps(secured)
    with closing(db_fn()) as conn, conn:
        conn.execute(
            """INSERT INTO system_settings (key, value, updated_at, updated_by)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at,
            updated_by = excluded.updated_by""",
            (key, val_str, now_iso, updated_by),
        )
    return True


def get_masked_settings(db_fn, default_ai_config=_fleet_ai.DEFAULT_AI_CONFIG, default_ti_config=DEFAULT_THREAT_INTEL_CONFIG):
    ai = _fleet_ai.merge_ai_defaults(get_system_setting(db_fn, "ai_config", default_ai_config))
    ti = get_system_setting(db_fn, "threat_intel_config", default_ti_config)

    ai_safe = dict(ai)
    primary_key = (ai_safe.get("api_key") or "").strip() or _fleet_ai.resolve_provider_env_key(ai_safe.get("provider"))
    ai_safe["has_api_key"] = bool(primary_key)
    ai_safe["api_key_masked"] = mask_secret(primary_key)
    ai_safe["api_key"] = ai_safe["api_key_masked"]

    fb_key = (ai_safe.get("fallback_api_key") or "").strip() or _fleet_ai.resolve_provider_env_key(ai_safe.get("fallback_provider"))
    ai_safe["has_fallback_api_key"] = bool(fb_key)
    ai_safe["fallback_api_key_masked"] = mask_secret(fb_key)
    ai_safe["fallback_api_key"] = ai_safe["fallback_api_key_masked"]

    masked_saved = []
    for item in ai_safe.get("saved_api_keys") or []:
        if not isinstance(item, dict):
            continue
        raw_k = str(item.get("api_key") or "").strip()
        masked_k = mask_secret(raw_k)
        masked_saved.append(
            {
                "id": str(item.get("id") or ""),
                "name": str(item.get("name") or "Saved Key"),
                "provider": str(item.get("provider") or "google"),
                "model": str(item.get("model") or ""),
                "base_url": str(item.get("base_url") or ""),
                "has_api_key": bool(raw_k),
                "api_key_masked": masked_k,
                "api_key": masked_k,
                "models": _fleet_ai.sanitize_discovered_models(item.get("models") or []),
                "models_updated_at": str(item.get("models_updated_at") or ""),
            }
        )
    ai_safe["saved_api_keys"] = masked_saved

    ti_safe = json.loads(json.dumps(ti))
    sources = ti_safe.get("sources", {})
    if "virustotal" in sources:
        vt_key = sources["virustotal"].get("api_key") or os.environ.get("VIRUSTOTAL_API_KEY") or ""
        sources["virustotal"]["has_api_key"] = bool(vt_key)
        sources["virustotal"]["api_key_masked"] = mask_secret(vt_key)
        sources["virustotal"]["api_key"] = sources["virustotal"]["api_key_masked"]

    if "malwarebazaar" in sources:
        mb_key = sources["malwarebazaar"].get("api_key") or os.environ.get("MALWAREBAZAAR_API_KEY") or ""
        sources["malwarebazaar"]["has_api_key"] = bool(mb_key)
        sources["malwarebazaar"]["api_key_masked"] = mask_secret(mb_key)
        sources["malwarebazaar"]["api_key"] = sources["malwarebazaar"]["api_key_masked"]

    if "alienvault_otx" in sources:
        otx_key = sources["alienvault_otx"].get("api_key") or os.environ.get("OTX_API_KEY") or ""
        sources["alienvault_otx"]["has_api_key"] = bool(otx_key)
        sources["alienvault_otx"]["api_key_masked"] = mask_secret(otx_key)
        sources["alienvault_otx"]["api_key"] = sources["alienvault_otx"]["api_key_masked"]

    if "misp" in sources and "api_key" in sources["misp"]:
        misp_key = sources["misp"].get("api_key") or ""
        sources["misp"]["has_api_key"] = bool(misp_key)
        sources["misp"]["api_key_masked"] = mask_secret(misp_key)
        sources["misp"]["api_key"] = sources["misp"]["api_key_masked"]

    tg = resolve_runtime_telegram_config(db_fn)
    tg_safe = {
        "enabled": bool(tg.get("enabled")),
        "has_bot_token": bool(tg.get("bot_token")),
        "bot_token_masked": mask_secret(tg.get("bot_token") or ""),
        "bot_token": mask_secret(tg.get("bot_token") or ""),
        "chat_id": tg.get("chat_id") or "",
        "allowed_chat_ids": tg.get("allowed_chat_ids") or "",
        "allowed_user_ids": tg.get("allowed_user_ids") or "",
    }

    notif_safe = mask_notifications_config(resolve_runtime_notifications_config(db_fn))

    return {
        "ai_config": ai_safe,
        "threat_intel_config": ti_safe,
        "telegram_config": tg_safe,
        "notification_channels_config": notif_safe,
    }


def resolve_runtime_notifications_config(db_fn):
    stored = get_system_setting(db_fn, "notification_channels_config", _fleet_notif.DEFAULT_NOTIFICATIONS_CONFIG)
    return _fleet_notif.resolve_runtime_notifications_config(stored)


def mask_notifications_config(cfg):
    safe = _fleet_notif.merge_notifications_defaults(cfg)
    for ch, secret_fields in (
        ("slack", ("webhook_url", "signing_secret")),
        ("discord", ("webhook_url",)),
        ("teams", ("webhook_url",)),
        ("pagerduty", ("routing_key",)),
        ("webhook", ("hmac_secret",)),
    ):
        ch_obj = safe.get(ch)
        if not isinstance(ch_obj, dict):
            continue
        for sf in secret_fields:
            raw_val = str(ch_obj.get(sf) or "").strip()
            masked = mask_secret(raw_val)
            ch_obj[f"has_{sf}"] = bool(raw_val)
            ch_obj[f"{sf}_masked"] = masked
            ch_obj[sf] = masked
    return safe


def resolve_runtime_telegram_config(db_fn):
    stored = get_system_setting(db_fn, "telegram_config", DEFAULT_TELEGRAM_CONFIG)
    if not isinstance(stored, dict):
        stored = {}
    bot_token = str(stored.get("bot_token") or "").strip() or os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = str(stored.get("chat_id") or "").strip() or os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    allowed_chat_ids = (
        str(stored.get("allowed_chat_ids") or "").strip()
        or os.environ.get("TELEGRAM_ALLOWED_CHAT_IDS", "").strip()
    )
    allowed_user_ids = (
        str(stored.get("allowed_user_ids") or "").strip()
        or os.environ.get("TELEGRAM_ALLOWED_USER_IDS", "").strip()
    )
    if not allowed_chat_ids and chat_id:
        allowed_chat_ids = chat_id
    enabled = bool(stored.get("enabled")) if "enabled" in stored else bool(bot_token and chat_id)
    if not stored.get("bot_token") and bot_token and chat_id:
        enabled = True
    return {
        "enabled": enabled,
        "bot_token": bot_token,
        "chat_id": chat_id,
        "allowed_chat_ids": allowed_chat_ids,
        "allowed_user_ids": allowed_user_ids,
    }


def test_telegram_connection(db_fn, bot_token="", chat_id="", send_test_message=True):
    runtime_tg = resolve_runtime_telegram_config(db_fn)
    tok = str(bot_token or "").strip()
    if not tok or "•" in tok:
        tok = runtime_tg["bot_token"]
    if not tok:
        raise ValueError("The Telegram bot token is not set")
    target_chat = str(chat_id or "").strip() or runtime_tg["chat_id"]

    def _clean(msg):
        return str(msg).replace(tok, "[REDACTED]")

    try:
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/getMe", method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            me_data = json.loads(resp.read().decode("utf-8"))
        if not me_data.get("ok"):
            raise ValueError("Telegram getMe returned ok=false")
        bot_info = me_data.get("result") or {}
        bot_username = str(bot_info.get("username") or "")

        sent_test = False
        if send_test_message and target_chat:
            body = json.dumps(
                {
                    "chat_id": target_chat,
                    "text": "[str8] Telegram connection verified from the dashboard.",
                }
            ).encode("utf-8")
            send_req = urllib.request.Request(
                f"https://api.telegram.org/bot{tok}/sendMessage",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(send_req, timeout=10) as send_resp:
                send_data = json.loads(send_resp.read().decode("utf-8"))
            if not send_data.get("ok"):
                raise ValueError("Telegram sendMessage returned ok=false")
            sent_test = True

        return {
            "success": True,
            "bot_username": bot_username,
            "chat_id": target_chat,
            "sent_test_message": sent_test,
        }
    except urllib.error.HTTPError as he:
        err_body = ""
        try:
            err_body = he.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise ValueError(_clean(f"Telegram HTTP {he.code}: {err_body or he.reason}")) from he
    except Exception as exc:
        raise ValueError(_clean(str(exc))) from exc


def update_system_settings(
    db_fn,
    payload,
    updated_by="admin",
    default_ai_config=_fleet_ai.DEFAULT_AI_CONFIG,
    default_ti_config=DEFAULT_THREAT_INTEL_CONFIG,
):
    curr_ai = _fleet_ai.merge_ai_defaults(get_system_setting(db_fn, "ai_config", default_ai_config))
    curr_ti = get_system_setting(db_fn, "threat_intel_config", default_ti_config)

    if "ai_config" in payload and isinstance(payload["ai_config"], dict):
        new_ai = payload["ai_config"]
        existing_saved = {
            str(k.get("id") or ""): k
            for k in (curr_ai.get("saved_api_keys") or [])
            if isinstance(k, dict) and k.get("id")
        }
        if "saved_api_keys" in new_ai and isinstance(new_ai["saved_api_keys"], list):
            next_saved = []
            for raw_item in new_ai["saved_api_keys"][:30]:
                cleaned_item = _fleet_ai.sanitize_saved_key_entry(raw_item, existing_saved, curr_ai=curr_ai)
                if cleaned_item:
                    next_saved.append(cleaned_item)
            curr_ai["saved_api_keys"] = next_saved

        for field in (
            "enabled",
            "provider",
            "model",
            "temperature",
            "max_tokens",
            "system_instruction",
            "custom_base_url",
            "primary_saved_key_id",
            "fallback_enabled",
            "fallback_provider",
            "fallback_model",
            "fallback_base_url",
            "fallback_saved_key_id",
        ):
            if field in new_ai:
                curr_ai[field] = new_ai[field]

        if new_ai.get("clear_api_key"):
            curr_ai["api_key"] = ""
        elif "api_key" in new_ai and new_ai["api_key"] and "•" not in str(new_ai["api_key"]):
            curr_ai["api_key"] = str(new_ai["api_key"]).strip()
        elif curr_ai.get("primary_saved_key_id"):
            p_id = str(curr_ai.get("primary_saved_key_id") or "").strip()
            saved_p = _fleet_ai.find_saved_key(curr_ai.get("saved_api_keys"), p_id)
            if saved_p is not None:
                prev_p = existing_saved.get(p_id, {})
                if saved_p.get("api_key", "") != prev_p.get("api_key", ""):
                    curr_ai["api_key"] = saved_p.get("api_key", "")
                elif new_ai.get("primary_saved_key_id") and saved_p.get("api_key"):
                    curr_ai["api_key"] = saved_p["api_key"]

        if new_ai.get("clear_fallback_api_key"):
            curr_ai["fallback_api_key"] = ""
        elif "fallback_api_key" in new_ai and new_ai["fallback_api_key"] and "•" not in str(new_ai["fallback_api_key"]):
            curr_ai["fallback_api_key"] = str(new_ai["fallback_api_key"]).strip()
        elif curr_ai.get("fallback_saved_key_id"):
            fb_id = str(curr_ai.get("fallback_saved_key_id") or "").strip()
            saved_fb = _fleet_ai.find_saved_key(curr_ai.get("saved_api_keys"), fb_id)
            if saved_fb is not None:
                prev_fb = existing_saved.get(fb_id, {})
                if saved_fb.get("api_key", "") != prev_fb.get("api_key", ""):
                    curr_ai["fallback_api_key"] = saved_fb.get("api_key", "")
                elif new_ai.get("fallback_saved_key_id") and saved_fb.get("api_key"):
                    curr_ai["fallback_api_key"] = saved_fb["api_key"]

        set_system_setting(db_fn, "ai_config", curr_ai, updated_by)

    if "threat_intel_config" in payload and isinstance(payload["threat_intel_config"], dict):
        new_ti = payload["threat_intel_config"]
        if "consensus_mode" in new_ti:
            curr_ti["consensus_mode"] = str(new_ti["consensus_mode"]).strip()
        if "cache_ttl" in new_ti and isinstance(new_ti["cache_ttl"], dict):
            curr_ti["cache_ttl"].update(new_ti["cache_ttl"])
        if "sources" in new_ti and isinstance(new_ti["sources"], dict):
            for sname, sval in new_ti["sources"].items():
                if sname in curr_ti.get("sources", {}) and isinstance(sval, dict):
                    target = curr_ti["sources"][sname]
                    clear_key = bool(sval.get("clear_api_key"))
                    if clear_key:
                        target["api_key"] = ""
                    for k, v in sval.items():
                        if k == "clear_api_key":
                            continue
                        if k == "api_key":
                            if not clear_key and v and "•" not in str(v):
                                target["api_key"] = str(v).strip()
                        else:
                            target[k] = v
                    target.pop("clear_api_key", None)
        set_system_setting(db_fn, "threat_intel_config", curr_ti, updated_by)

    if "telegram_config" in payload and isinstance(payload["telegram_config"], dict):
        curr_tg = get_system_setting(db_fn, "telegram_config", DEFAULT_TELEGRAM_CONFIG)
        if not isinstance(curr_tg, dict):
            curr_tg = dict(DEFAULT_TELEGRAM_CONFIG)
        new_tg = payload["telegram_config"]
        if "enabled" in new_tg:
            curr_tg["enabled"] = bool(new_tg["enabled"])
        if new_tg.get("clear_bot_token"):
            curr_tg["bot_token"] = ""
        elif "bot_token" in new_tg and new_tg["bot_token"] and "•" not in str(new_tg["bot_token"]):
            curr_tg["bot_token"] = str(new_tg["bot_token"]).strip()
        for fld in ("chat_id", "allowed_chat_ids", "allowed_user_ids"):
            if fld in new_tg:
                curr_tg[fld] = str(new_tg[fld] or "").strip()[:300]
        set_system_setting(db_fn, "telegram_config", curr_tg, updated_by)

    raw_notif = payload.get("notification_channels_config") or payload.get("notifications")
    if isinstance(raw_notif, dict):
        curr_notif = _fleet_notif.merge_notifications_defaults(
            get_system_setting(db_fn, "notification_channels_config", _fleet_notif.DEFAULT_NOTIFICATIONS_CONFIG)
        )
        secret_map = {
            "slack": ("webhook_url", "signing_secret"),
            "discord": ("webhook_url",),
            "teams": ("webhook_url",),
            "pagerduty": ("routing_key",),
            "webhook": ("hmac_secret",),
        }
        for ch in _fleet_notif.SUPPORTED_CHANNELS:
            new_ch = raw_notif.get(ch)
            if not isinstance(new_ch, dict):
                continue
            dst = curr_notif[ch]
            if "enabled" in new_ch:
                dst["enabled"] = bool(new_ch["enabled"])
            if "min_severity" in new_ch:
                dst["min_severity"] = _fleet_notif.normalize_severity(new_ch["min_severity"], dst["min_severity"])
            if ch == "slack" and "interactive_hitl" in new_ch:
                dst["interactive_hitl"] = bool(new_ch["interactive_hitl"])
            if ch == "pagerduty" and "api_url" in new_ch and new_ch["api_url"]:
                dst["api_url"] = str(new_ch["api_url"]).strip()[:512]
            if ch == "webhook" and "url" in new_ch:
                dst["url"] = str(new_ch["url"] or "").strip()[:512]
            for sf in secret_map.get(ch, ()):
                if new_ch.get(f"clear_{sf}"):
                    dst[sf] = ""
                elif sf in new_ch and new_ch[sf] and "•" not in str(new_ch[sf]):
                    dst[sf] = str(new_ch[sf]).strip()[:1024]
        set_system_setting(db_fn, "notification_channels_config", curr_notif, updated_by)

    return get_masked_settings(
        db_fn,
        default_ai_config=default_ai_config,
        default_ti_config=default_ti_config,
    )
