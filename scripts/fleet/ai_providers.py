"""AI provider configuration, model discovery, and inference helpers for fleet-monitor."""

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from . import security as _fleet_sec

DEFAULT_AI_CONFIG = {
    "enabled": True,
    "provider": "google",
    "model": "gemini-2.5-flash",
    "temperature": 0.3,
    "max_tokens": 1500,
    "system_instruction": (
        "You are a senior SOC analyst. Respond in clear, formal English. "
        "Write 2-3 concise sentences. Focus on immediate containment and severity."
    ),
    "api_key": "",
    "custom_base_url": "",
    "primary_saved_key_id": "",
    "fallback_enabled": True,
    "fallback_provider": "pollinations",
    "fallback_model": "deepseek/deepseek-v4-flash",
    "fallback_api_key": "",
    "fallback_base_url": "",
    "fallback_saved_key_id": "",
    "saved_api_keys": [],
}

PROVIDER_ENV_KEYS = {
    "google": "GEMINI_API_KEY",
    "pollinations": "POLLINATIONS_API_KEY",
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "experiential": "EXPERIENTIAL_API_KEY",
}

OPENAI_COMPAT_BASES = {
    "openai": "https://api.openai.com/v1",
    "pollinations": "https://gen.pollinations.ai/v1",
    "experiential": "https://api.experientiallabs.ai/v1",
}

OPENAI_COMPAT_DEFAULTS = {
    "openai": "gpt-4o-mini",
    "pollinations": "deepseek/deepseek-v4-flash",
    "experiential": "gpt-6-luna:free",
}

NON_CHAT_EXPERIENTIAL_MODELS = {
    "clef",
    "clef:free",
    "clef-flash",
    "gemini-decision-1",
    "gpt-6-luna-decisions",
    "gpt-6-luna-decisions:free",
    "jev-latest",
    "jev-latest:free",
}


def merge_ai_defaults(raw):
    merged = dict(DEFAULT_AI_CONFIG)
    if isinstance(raw, dict):
        merged.update(raw)
    if not isinstance(merged.get("saved_api_keys"), list):
        merged["saved_api_keys"] = []
    return merged


def resolve_provider_env_key(provider):
    env_name = PROVIDER_ENV_KEYS.get(str(provider or "").strip().lower(), "")
    return os.environ.get(env_name, "").strip() if env_name else ""


def find_saved_key(saved_keys, key_id):
    kid = str(key_id or "").strip()
    if not kid or not isinstance(saved_keys, list):
        return None
    for item in saved_keys:
        if isinstance(item, dict) and str(item.get("id", "")).strip() == kid:
            return item
    return None


def sanitize_discovered_models(raw_models):
    if not isinstance(raw_models, list):
        return []
    cleaned = []
    seen = set()
    for m in raw_models[:1000]:
        if not isinstance(m, dict):
            continue
        mid = str(m.get("id", "")).strip()
        if not mid or mid in seen:
            continue
        seen.add(mid)
        entry = {
            "id": mid,
            "label": str(m.get("label") or mid).strip(),
            "free": bool(m.get("free", False)),
            "chat_supported": bool(m.get("chat_supported", True)),
        }
        if m.get("context_window") is not None:
            try:
                entry["context_window"] = int(m["context_window"])
            except (TypeError, ValueError):
                pass
        cleaned.append(entry)
    return cleaned


def sanitize_saved_key_entry(item, existing_by_id, curr_ai=None):
    if not isinstance(item, dict):
        return None
    kid = str(item.get("id") or "").strip() or f"key_{uuid.uuid4().hex[:10]}"
    prev = existing_by_id.get(kid, {})
    raw_in = str(item.get("api_key") or "").strip()
    if item.get("clear_api_key"):
        final_key = ""
    elif raw_in and "•" not in raw_in:
        final_key = raw_in
    else:
        final_key = str(prev.get("api_key") or "").strip()
        if not final_key and isinstance(curr_ai, dict):
            slot_src = str(item.get("copy_from_slot") or "").strip().lower()
            if slot_src == "primary":
                final_key = str(curr_ai.get("api_key") or "").strip()
                if not final_key:
                    ref_saved = find_saved_key(curr_ai.get("saved_api_keys"), curr_ai.get("primary_saved_key_id"))
                    if ref_saved:
                        final_key = str(ref_saved.get("api_key") or "").strip()
            elif slot_src == "fallback":
                final_key = str(curr_ai.get("fallback_api_key") or "").strip()
                if not final_key:
                    ref_saved = find_saved_key(curr_ai.get("saved_api_keys"), curr_ai.get("fallback_saved_key_id"))
                    if ref_saved:
                        final_key = str(ref_saved.get("api_key") or "").strip()

    models = (
        sanitize_discovered_models(item.get("models"))
        if "models" in item
        else sanitize_discovered_models(prev.get("models", []))
    )
    return {
        "id": kid,
        "name": str(item.get("name") or prev.get("name") or "Saved Key").strip()[:80],
        "provider": str(item.get("provider") or prev.get("provider") or "google").strip().lower(),
        "model": str(item.get("model") or prev.get("model") or "").strip(),
        "base_url": str(item.get("base_url") if "base_url" in item else prev.get("base_url") or "").strip(),
        "api_key": final_key,
        "models": models,
        "models_updated_at": str(
            item.get("models_updated_at") if "models_updated_at" in item else prev.get("models_updated_at") or ""
        ).strip(),
    }


def resolve_ai_key(inline_key, saved_key_id, stored_ai, slot_key_field="api_key", provider=""):
    s = str(inline_key or "").strip()
    if s and "•" not in s:
        return s
    saved = find_saved_key((stored_ai or {}).get("saved_api_keys"), saved_key_id)
    if saved and str(saved.get("api_key") or "").strip():
        return str(saved["api_key"]).strip()
    if slot_key_field and stored_ai:
        slot_val = str(stored_ai.get(slot_key_field) or "").strip()
        if slot_val:
            return slot_val
    return resolve_provider_env_key(provider)


def format_http_error(exc, effective_key=""):
    detail = ""
    if isinstance(exc, urllib.error.HTTPError):
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()[:2000]
            detail = f"HTTP {exc.code}: {body or exc.reason}"
        except Exception:
            detail = f"HTTP {exc.code}: {exc.reason}"
    else:
        detail = str(exc)
    if effective_key and len(effective_key) > 6:
        detail = detail.replace(effective_key, "[REDACTED]")
    return detail


def base_url_allowed_for_stored_key(stored_ai, prov, base_url, saved_key_id=None, slot_field=""):
    """Izinkan stored key dipakai ke host resmi provider atau base_url milik config tersimpan sendiri."""
    clean_base = str(base_url or "").strip().rstrip("/")
    if not clean_base:
        return True
    if _fleet_sec.provider_host_allows_stored_key(prov, clean_base):
        return True
    saved = find_saved_key((stored_ai or {}).get("saved_api_keys"), saved_key_id)
    if saved and str(saved.get("base_url") or "").strip().rstrip("/") == clean_base:
        return True
    if slot_field == "api_key" and clean_base == str((stored_ai or {}).get("custom_base_url") or "").strip().rstrip("/"):
        return True
    if slot_field == "fallback_api_key" and clean_base == str((stored_ai or {}).get("fallback_base_url") or "").strip().rstrip("/"):
        return True
    return False


def invoke_ai_provider(
    provider,
    model_name,
    prompt,
    api_key=None,
    base_url=None,
    temperature=0.3,
    max_tokens=300,
    system_instruction=None,
    circuit_breaker=None,
):
    start_t = time.time()
    cb = circuit_breaker
    prov = str(provider or "google").strip().lower()
    model_id = str(model_name or "").strip()
    clean_prompt = prompt or "Test prompt for SOC security triage"
    effective_key = (api_key or "").strip()
    if "•" in effective_key:
        effective_key = ""
    if not effective_key:
        effective_key = resolve_provider_env_key(prov)
    clean_base = str(base_url or "").strip().rstrip("/")
    try:
        temp = max(0.0, min(2.0, float(temperature) if temperature is not None else 0.3))
    except (TypeError, ValueError):
        temp = 0.3
    try:
        tok = max(1, min(8192, int(max_tokens) if max_tokens is not None else 300))
    except (TypeError, ValueError):
        tok = 300
    sys_inst = str(system_instruction or "").strip()

    if prov == "google":
        if not effective_key:
            return {"success": False, "provider": prov, "model": model_id or "gemini-2.5-flash", "error": "The Google Gemini API key is not configured"}
        model_id = model_id or "gemini-2.5-flash"
        safe_model = urllib.parse.quote(model_id, safe="")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{safe_model}:generateContent"
        try:
            _fleet_sec.validate_outbound_url(url)
        except ValueError as ve:
            return {"success": False, "provider": prov, "model": model_id, "error": str(ve)}
        body_data = {
            "contents": [{"parts": [{"text": clean_prompt}]}],
            "generationConfig": {"temperature": temp, "maxOutputTokens": tok},
        }
        if sys_inst:
            body_data["systemInstruction"] = {"parts": [{"text": sys_inst}]}
        req = urllib.request.Request(
            url,
            data=json.dumps(body_data).encode("utf-8"),
            headers={"Content-Type": "application/json", "x-goog-api-key": effective_key},
            method="POST",
        )
        try:
            with _fleet_sec.urlopen_validated(req, timeout=20, allow_redirects=False) as resp:
                res_json = json.loads(resp.read().decode("utf-8"))
                parts = res_json.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])
                text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
                latency = int((time.time() - start_t) * 1000)
                if not text.strip():
                    if cb:
                        cb.record_failure(prov, "empty response")
                    return {"success": False, "provider": prov, "model": model_id, "error": "Gemini returned an empty response"}
                if cb:
                    cb.record_success(prov)
                return {
                    "success": True,
                    "model": model_id,
                    "provider": "google",
                    "latency_ms": latency,
                    "response": text.strip(),
                }
        except Exception as e:
            err_msg = format_http_error(e, effective_key)
            immediate = isinstance(e, urllib.error.HTTPError) and e.code in (401, 402, 403)
            if cb:
                cb.record_failure(prov, err_msg, immediate_open=immediate)
            return {"success": False, "provider": prov, "model": model_id, "error": f"Gemini error: {err_msg}"}

    if prov == "anthropic":
        if not effective_key:
            return {"success": False, "provider": prov, "model": model_id or "claude-3-5-sonnet-latest", "error": "The Anthropic Claude API key is not configured"}
        model_id = model_id or "claude-3-5-sonnet-latest"
        url = f"{clean_base}/messages" if clean_base else "https://api.anthropic.com/v1/messages"
        try:
            _fleet_sec.validate_outbound_url(url)
        except ValueError as ve:
            return {"success": False, "provider": prov, "model": model_id, "error": str(ve)}
        body_data = {
            "model": model_id,
            "max_tokens": tok,
            "temperature": temp,
            "messages": [{"role": "user", "content": clean_prompt}],
        }
        if sys_inst:
            body_data["system"] = sys_inst
        req = urllib.request.Request(
            url,
            data=json.dumps(body_data).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": effective_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        try:
            with _fleet_sec.urlopen_validated(req, timeout=25, allow_redirects=False) as resp:
                res_json = json.loads(resp.read().decode("utf-8"))
                blocks = res_json.get("content", [])
                text = "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text")
                latency = int((time.time() - start_t) * 1000)
                if not text.strip():
                    if cb:
                        cb.record_failure(prov, "empty response")
                    return {"success": False, "provider": prov, "model": model_id, "error": "Anthropic returned an empty response"}
                if cb:
                    cb.record_success(prov)
                return {
                    "success": True,
                    "model": model_id,
                    "provider": "anthropic",
                    "latency_ms": latency,
                    "response": text.strip(),
                }
        except Exception as e:
            err_msg = format_http_error(e, effective_key)
            immediate = isinstance(e, urllib.error.HTTPError) and e.code in (401, 402, 403)
            if cb:
                cb.record_failure(prov, err_msg, immediate_open=immediate)
            return {"success": False, "provider": prov, "model": model_id, "error": f"Anthropic error: {err_msg}"}

    if prov in OPENAI_COMPAT_BASES or (prov == "custom" and clean_base):
        if prov in ("openai", "experiential") and not effective_key:
            label = "OpenAI" if prov == "openai" else "Experiential Labs"
            return {"success": False, "provider": prov, "model": model_id or OPENAI_COMPAT_DEFAULTS[prov], "error": f"The {label} API key is not configured"}
        model_id = model_id or OPENAI_COMPAT_DEFAULTS.get(prov, "default-model")
        endpoint_base = clean_base or OPENAI_COMPAT_BASES.get(prov, "")
        url = endpoint_base if endpoint_base.endswith("/chat/completions") else f"{endpoint_base}/chat/completions"
        try:
            _fleet_sec.validate_outbound_url(url)
        except ValueError as ve:
            return {"success": False, "provider": prov, "model": model_id, "error": str(ve)}
        headers = {"Content-Type": "application/json", "User-Agent": "soar-fleet-monitor/1.0"}
        if effective_key:
            headers["Authorization"] = f"Bearer {effective_key}"
        messages = []
        if sys_inst:
            messages.append({"role": "system", "content": sys_inst})
        messages.append({"role": "user", "content": clean_prompt})
        body_data = {
            "model": model_id,
            "temperature": temp,
            "messages": messages,
        }
        if prov == "openai":
            body_data["max_completion_tokens"] = tok
        else:
            body_data["max_tokens"] = tok

        last_exc = None
        last_err_msg = ""
        res_json = None
        for _attempt in range(3):
            req = urllib.request.Request(
                url,
                data=json.dumps(body_data).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            try:
                with _fleet_sec.urlopen_validated(req, timeout=25, allow_redirects=False) as resp:
                    res_json = json.loads(resp.read().decode("utf-8"))
                break
            except Exception as e:
                last_exc = e
                last_err_msg = format_http_error(e, effective_key)
                if isinstance(e, urllib.error.HTTPError) and e.code == 400:
                    err_lower = last_err_msg.lower()
                    adjusted = False
                    if "max_tokens" in body_data and "max_tokens" in err_lower and "max_completion_tokens" in err_lower:
                        body_data["max_completion_tokens"] = body_data.pop("max_tokens")
                        adjusted = True
                    elif (
                        "max_completion_tokens" in body_data
                        and "max_completion_tokens" in err_lower
                        and ("unsupported" in err_lower or "not supported" in err_lower)
                    ):
                        body_data["max_tokens"] = body_data.pop("max_completion_tokens")
                        adjusted = True
                    if (
                        "temperature" in body_data
                        and "temperature" in err_lower
                        and ("unsupported" in err_lower or "not supported" in err_lower or "does not support" in err_lower)
                    ):
                        body_data.pop("temperature", None)
                        adjusted = True
                    if adjusted:
                        continue
                break

        if res_json is not None:
            msg = res_json.get("choices", [{}])[0].get("message", {})
            text = (msg.get("content") if isinstance(msg, dict) else "") or ""
            latency = int((time.time() - start_t) * 1000)
            if not str(text).strip():
                if cb:
                    cb.record_failure(prov, "empty response")
                return {"success": False, "provider": prov, "model": model_id, "error": f"{prov} returned an empty response"}
            if cb:
                cb.record_success(prov)
            return {
                "success": True,
                "model": model_id,
                "provider": prov,
                "latency_ms": latency,
                "response": str(text).strip(),
            }
        immediate = isinstance(last_exc, urllib.error.HTTPError) and last_exc.code in (401, 402, 403)
        if cb:
            cb.record_failure(prov, last_err_msg, immediate_open=immediate)
        return {"success": False, "provider": prov, "model": model_id, "error": f"{prov} error: {last_err_msg}"}

    # Custom tanpa base URL: mode simulasi lokal untuk pengujian offline
    return {
        "success": True,
        "model": model_id or "custom-local",
        "provider": prov,
        "latency_ms": 12,
        "response": (
            f"Simulated AI response for model '{model_id}' "
            f"(Provider: {prov}). Analysis is ready."
        ),
    }


def fetch_provider_models(
    provider,
    api_key=None,
    base_url=None,
    saved_key_id=None,
    slot=None,
    get_setting_fn=None,
):
    prov = str(provider or "google").strip().lower()
    raw_ai = get_setting_fn("ai_config", DEFAULT_AI_CONFIG) if get_setting_fn else DEFAULT_AI_CONFIG
    stored_ai = merge_ai_defaults(raw_ai)
    slot_field = ""
    if slot == "primary" and stored_ai.get("provider") == prov:
        slot_field = "api_key"
    elif slot == "fallback" and stored_ai.get("fallback_provider") == prov:
        slot_field = "fallback_api_key"
    saved_entry = find_saved_key(stored_ai.get("saved_api_keys"), saved_key_id)
    clean_base = str(base_url or (saved_entry.get("base_url") if saved_entry else "") or "").strip().rstrip("/")
    using_stored_secret = bool(saved_key_id or slot_field) and not (api_key and "•" not in str(api_key))
    if clean_base and using_stored_secret and not base_url_allowed_for_stored_key(
        stored_ai, prov, clean_base, saved_key_id=saved_key_id, slot_field=slot_field
    ):
        return {
            "success": False,
            "provider": prov,
            "error": "Refused: a saved API key cannot be sent to a base URL outside the provider's own host",
        }
    effective_key = resolve_ai_key(api_key, saved_key_id, stored_ai, slot_field, prov)

    if prov == "google":
        if not effective_key:
            return {"success": False, "provider": prov, "error": "A Google Gemini API key is required to load models"}
        url = "https://generativelanguage.googleapis.com/v1beta/models"
        try:
            _fleet_sec.validate_outbound_url(url)
        except ValueError as ve:
            return {"success": False, "provider": prov, "error": str(ve)}
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "x-goog-api-key": effective_key},
            method="GET",
        )
        try:
            with _fleet_sec.urlopen_validated(req, timeout=20, allow_redirects=False) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            models = []
            for m in data.get("models", []):
                methods = m.get("supportedGenerationMethods") or []
                if "generateContent" not in methods:
                    continue
                raw_name = str(m.get("name", ""))
                mid = raw_name[7:] if raw_name.startswith("models/") else raw_name
                if not mid:
                    continue
                disp = str(m.get("displayName") or mid).strip()
                models.append(
                    {
                        "id": mid,
                        "label": f"{mid} ({disp})" if disp and disp != mid else mid,
                        "free": False,
                        "chat_supported": True,
                        "context_window": m.get("inputTokenLimit"),
                    }
                )
            models.sort(key=lambda x: x["id"])
            return {"success": True, "provider": prov, "models": models, "total": len(models), "free_count": 0}
        except Exception as e:
            return {"success": False, "provider": prov, "error": f"Could not load Google models: {format_http_error(e, effective_key)}"}

    if prov == "anthropic":
        if not effective_key:
            return {"success": False, "provider": prov, "error": "An Anthropic API key is required to load models"}
        base = clean_base or "https://api.anthropic.com/v1"
        url = f"{base}/models"
        try:
            _fleet_sec.validate_outbound_url(url)
        except ValueError as ve:
            return {"success": False, "provider": prov, "error": str(ve)}
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "x-api-key": effective_key,
                "anthropic-version": "2023-06-01",
            },
            method="GET",
        )
        try:
            with _fleet_sec.urlopen_validated(req, timeout=20, allow_redirects=False) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            models = []
            for m in data.get("data", []):
                mid = str(m.get("id", "")).strip()
                if not mid:
                    continue
                disp = str(m.get("display_name") or mid).strip()
                models.append(
                    {
                        "id": mid,
                        "label": f"{mid} ({disp})" if disp and disp != mid else mid,
                        "free": False,
                        "chat_supported": True,
                    }
                )
            models.sort(key=lambda x: x["id"])
            return {"success": True, "provider": prov, "models": models, "total": len(models), "free_count": 0}
        except Exception as e:
            return {"success": False, "provider": prov, "error": f"Could not load Anthropic models: {format_http_error(e, effective_key)}"}

    if prov in OPENAI_COMPAT_BASES or (prov == "custom" and clean_base):
        if prov in ("openai", "experiential") and not effective_key:
            label = "OpenAI" if prov == "openai" else "Experiential Labs"
            return {"success": False, "provider": prov, "error": f"A {label} API key is required to load models"}
        endpoint_base = clean_base or OPENAI_COMPAT_BASES.get(prov, "")
        if endpoint_base.endswith("/chat/completions"):
            endpoint_base = endpoint_base[: -len("/chat/completions")]
        url = endpoint_base if endpoint_base.endswith("/models") else f"{endpoint_base}/models"
        try:
            _fleet_sec.validate_outbound_url(url)
        except ValueError as ve:
            return {"success": False, "provider": prov, "error": str(ve)}
        headers = {"Accept": "application/json", "User-Agent": "soar-fleet-monitor/1.0"}
        if effective_key:
            headers["Authorization"] = f"Bearer {effective_key}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with _fleet_sec.urlopen_validated(req, timeout=20, allow_redirects=False) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            raw_list = data.get("data") if isinstance(data, dict) else data
            if not isinstance(raw_list, list):
                raw_list = []
            models = []
            for m in raw_list:
                if not isinstance(m, dict):
                    continue
                mid = str(m.get("id") or m.get("name") or "").strip()
                if not mid:
                    continue
                pricing = m.get("pricing") if isinstance(m.get("pricing"), dict) else {}
                in_nano = pricing.get("input_nano_usd_per_million_tokens")
                out_nano = pricing.get("output_nano_usd_per_million_tokens")
                is_free = (
                    (in_nano == 0 and out_nano == 0)
                    or ":free" in mid.lower()
                    or bool(m.get("is_free"))
                )
                chat_ok = True
                if m.get("supports_completions") is False or (
                    prov == "experiential" and mid.lower() in NON_CHAT_EXPERIENTIAL_MODELS
                ):
                    chat_ok = False
                ctx = m.get("context_window_tokens") or m.get("context_length")
                tag = ""
                if is_free and not chat_ok:
                    tag = " [Free - Non-Chat]"
                elif is_free:
                    tag = " [FREE]"
                elif not chat_ok:
                    tag = " [Non-Chat]"
                models.append(
                    {
                        "id": mid,
                        "label": f"{mid}{tag}",
                        "free": bool(is_free),
                        "chat_supported": chat_ok,
                        "context_window": ctx,
                    }
                )
            models.sort(key=lambda x: (not (x["free"] and x["chat_supported"]), not x["free"], not x["chat_supported"], x["id"]))
            free_count = sum(1 for x in models if x["free"])
            return {"success": True, "provider": prov, "models": models, "total": len(models), "free_count": free_count}
        except Exception as e:
            return {"success": False, "provider": prov, "error": f"Could not load {prov} models: {format_http_error(e, effective_key)}"}

    return {"success": False, "provider": prov, "error": "Enter the base URL to load models from a custom endpoint"}


def test_ai_inference(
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
    get_setting_fn=None,
    invoke_fn=None,
    circuit_breaker=None,
):
    raw_ai = get_setting_fn("ai_config", DEFAULT_AI_CONFIG) if get_setting_fn else DEFAULT_AI_CONFIG
    stored_ai = merge_ai_defaults(raw_ai)
    invoke = invoke_fn or (lambda *a, **kw: invoke_ai_provider(*a, circuit_breaker=circuit_breaker, **kw))

    if target == "fallback":
        fb = fallback_config if isinstance(fallback_config, dict) else {}
        fb_prov = fb.get("provider") or stored_ai.get("fallback_provider") or "pollinations"
        fb_model = fb.get("model") or stored_ai.get("fallback_model") or "deepseek/deepseek-v4-flash"
        fb_slot = "fallback_api_key" if stored_ai.get("fallback_provider") == fb_prov else ""
        fb_saved = find_saved_key(stored_ai.get("saved_api_keys"), fb.get("saved_key_id"))
        fb_base = fb.get("base_url") if fb.get("base_url") is not None else (fb_saved.get("base_url") if fb_saved else stored_ai.get("fallback_base_url"))
        if fb_base and not (fb.get("api_key") and "•" not in str(fb.get("api_key"))) and not base_url_allowed_for_stored_key(
            stored_ai, fb_prov, fb_base, saved_key_id=fb.get("saved_key_id"), slot_field="fallback_api_key"
        ):
            return {"success": False, "provider": fb_prov, "model": fb_model, "error": "Refused: a saved API key cannot be sent to an unknown base URL"}
        fb_key = resolve_ai_key(fb.get("api_key"), fb.get("saved_key_id"), stored_ai, fb_slot, fb_prov)
        return invoke(
            fb_prov,
            fb_model,
            prompt,
            api_key=fb_key,
            base_url=fb_base,
            temperature=temperature,
            max_tokens=max_tokens,
            system_instruction=system_instruction,
        )

    p_slot = "api_key" if stored_ai.get("provider") == provider else ""
    p_saved = find_saved_key(stored_ai.get("saved_api_keys"), saved_key_id)
    eff_base = base_url if base_url not in (None, "") else (p_saved.get("base_url") if p_saved else stored_ai.get("custom_base_url"))
    if eff_base and not (api_key and "•" not in str(api_key)) and not base_url_allowed_for_stored_key(
        stored_ai, provider, eff_base, saved_key_id=saved_key_id, slot_field="api_key"
    ):
        return {"success": False, "provider": provider, "model": model_name, "error": "Refused: a saved API key cannot be sent to an unknown base URL"}
    eff_key = resolve_ai_key(api_key, saved_key_id, stored_ai, p_slot, provider)

    if target == "auto" and circuit_breaker is not None and circuit_breaker.is_open(provider):
        primary_res = {
            "success": False,
            "provider": provider,
            "model": model_name,
            "error": "The primary provider is paused after repeated failures",
        }
    else:
        primary_res = invoke(
            provider,
            model_name,
            prompt,
            api_key=eff_key,
            base_url=eff_base,
            temperature=temperature,
            max_tokens=max_tokens,
            system_instruction=system_instruction,
        )
    if primary_res.get("success") or target != "auto":
        return primary_res

    fb = fallback_config if isinstance(fallback_config, dict) else {}
    fb_enabled = fb.get("enabled") if "enabled" in fb else stored_ai.get("fallback_enabled", True)
    if not fb_enabled:
        return primary_res

    fb_prov = fb.get("provider") or stored_ai.get("fallback_provider") or "pollinations"
    fb_model = fb.get("model") or stored_ai.get("fallback_model") or "deepseek/deepseek-v4-flash"
    fb_slot = "fallback_api_key" if stored_ai.get("fallback_provider") == fb_prov else ""
    fb_saved = find_saved_key(stored_ai.get("saved_api_keys"), fb.get("saved_key_id"))
    fb_base = fb.get("base_url") if fb.get("base_url") is not None else (fb_saved.get("base_url") if fb_saved else stored_ai.get("fallback_base_url"))
    if fb_base and not (fb.get("api_key") and "•" not in str(fb.get("api_key"))) and not base_url_allowed_for_stored_key(
        stored_ai, fb_prov, fb_base, saved_key_id=fb.get("saved_key_id"), slot_field="fallback_api_key"
    ):
        return {"success": False, "provider": fb_prov, "model": fb_model, "error": "Refused: a saved API key cannot be sent to an unknown base URL"}
    fb_key = resolve_ai_key(fb.get("api_key"), fb.get("saved_key_id"), stored_ai, fb_slot, fb_prov)
    fb_res = invoke(
        fb_prov,
        fb_model,
        prompt,
        api_key=fb_key,
        base_url=fb_base,
        temperature=temperature,
        max_tokens=max_tokens,
        system_instruction=system_instruction,
    )
    if fb_res.get("success"):
        fb_res["used_fallback"] = True
        fb_res["primary_error"] = primary_res.get("error")
        return fb_res
    return {
        "success": False,
        "provider": provider,
        "model": model_name,
        "error": f"Primary failed ({primary_res.get('error')}) | Fallback failed ({fb_res.get('error')})",
    }
