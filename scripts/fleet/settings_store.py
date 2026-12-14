"""Encrypted dynamic AI and Threat Intelligence settings persistence."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os

from . import ai_providers as _fleet_ai
from . import security as _fleet_sec

WITA = timezone(timedelta(hours=8))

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

    return {
        "ai_config": ai_safe,
        "threat_intel_config": ti_safe,
    }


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
                cleaned_item = _fleet_ai.sanitize_saved_key_entry(raw_item, existing_saved)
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
        elif new_ai.get("primary_saved_key_id"):
            saved_p = _fleet_ai.find_saved_key(curr_ai.get("saved_api_keys"), new_ai.get("primary_saved_key_id"))
            if saved_p and saved_p.get("api_key"):
                curr_ai["api_key"] = saved_p["api_key"]

        if new_ai.get("clear_fallback_api_key"):
            curr_ai["fallback_api_key"] = ""
        elif "fallback_api_key" in new_ai and new_ai["fallback_api_key"] and "•" not in str(new_ai["fallback_api_key"]):
            curr_ai["fallback_api_key"] = str(new_ai["fallback_api_key"]).strip()
        elif new_ai.get("fallback_saved_key_id"):
            saved_fb = _fleet_ai.find_saved_key(curr_ai.get("saved_api_keys"), new_ai.get("fallback_saved_key_id"))
            if saved_fb and saved_fb.get("api_key"):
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
                    for k, v in sval.items():
                        if k == "api_key":
                            if v and "•" not in str(v):
                                target["api_key"] = str(v).strip()
                        else:
                            target[k] = v
        set_system_setting(db_fn, "threat_intel_config", curr_ti, updated_by)

    return get_masked_settings(
        db_fn,
        default_ai_config=default_ai_config,
        default_ti_config=default_ti_config,
    )
