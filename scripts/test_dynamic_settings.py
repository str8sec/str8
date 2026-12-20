#!/usr/bin/env python3
"""
Unit test untuk Konfigurasi Dinamis AI Engine & Multi-Source Threat Intel (Tahap 3).
Memverifikasi:
- Seeding default konfigurasi dinamis (AI model Gemini 2.5 Flash, VT, MB, OTX)
- Pengambilan konfigurasi dengan masking API key
- Pembaruan konfigurasi dinamis (model AI, temperature, threshold, dan consensus mode)
- Pengujian inferensi AI (_test_ai_inference)
- Proteksi agar masking key tidak menimpa nilai secret asli
- Endpoint runtime-config untuk konsumsi n8n
"""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

_TEST_DIR = tempfile.TemporaryDirectory()
os.environ["FLEET_EVENTS_DB"] = os.path.join(_TEST_DIR.name, "test-settings.db")
os.environ["FLEET_COMMAND_TOKEN"] = "test-command-token-settings-12345"

MODULE_PATH = Path(__file__).with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor", MODULE_PATH)
assert SPEC and SPEC.loader
fm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fm)


class TestDynamicSettings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fm._event_store_init()

    def test_01_default_settings_seeded(self):
        settings = fm._get_masked_settings()
        self.assertIn("ai_config", settings)
        self.assertIn("threat_intel_config", settings)

        ai = settings["ai_config"]
        self.assertEqual(ai["model"], "gemini-2.5-flash")
        self.assertEqual(ai["provider"], "google")
        self.assertEqual(ai["temperature"], 0.3)

        ti = settings["threat_intel_config"]
        self.assertEqual(ti["consensus_mode"], "ensemble")
        sources = ti["sources"]
        self.assertTrue(sources["virustotal"]["enabled"])
        self.assertTrue(sources["malwarebazaar"]["enabled"])
        self.assertTrue(sources["alienvault_otx"]["enabled"])

    def test_02_update_ai_model_and_params(self):
        # Update model ke gemini-1.5-pro dengan temperature 0.5
        payload = {
            "ai_config": {
                "model": "gemini-1.5-pro",
                "temperature": 0.5,
                "max_tokens": 2000,
            }
        }
        res = fm._update_system_settings(payload, updated_by="admin_test")
        ai = res["ai_config"]
        self.assertEqual(ai["model"], "gemini-1.5-pro")
        self.assertEqual(ai["temperature"], 0.5)
        self.assertEqual(ai["max_tokens"], 2000)

        # Kembalikan ke gemini-2.5-flash
        fm._update_system_settings(
            {"ai_config": {"model": "gemini-2.5-flash", "temperature": 0.3}},
            updated_by="admin_test",
        )

    def test_03_update_threat_intel_sources_and_thresholds(self):
        payload = {
            "threat_intel_config": {
                "consensus_mode": "majority",
                "sources": {
                    "virustotal": {"min_engines_high": 7, "min_engines_critical": 25},
                    "alienvault_otx": {"min_pulses": 2},
                },
            }
        }
        res = fm._update_system_settings(payload, updated_by="admin_test")
        ti = res["threat_intel_config"]
        self.assertEqual(ti["consensus_mode"], "majority")
        self.assertEqual(ti["sources"]["virustotal"]["min_engines_high"], 7)
        self.assertEqual(ti["sources"]["alienvault_otx"]["min_pulses"], 2)

    def test_04_mask_secret_protection(self):
        # Set API key asli
        fm._update_system_settings(
            {"ai_config": {"api_key": "AIzaSyTestSecretKey1234567890"}},
            updated_by="admin_test",
        )
        settings = fm._get_masked_settings()
        masked = settings["ai_config"]["api_key"]
        self.assertTrue("••••••••" in masked)
        self.assertTrue(settings["ai_config"]["has_api_key"])

        # Kirim ulang payload dengan nilai masking (seperti dari form UI)
        fm._update_system_settings(
            {"ai_config": {"api_key": masked, "temperature": 0.4}},
            updated_by="admin_test",
        )
        raw_ai = fm._get_system_setting("ai_config")
        # Nilai asli di database tidak boleh ditimpa menjadi "••••••••"
        self.assertEqual(raw_ai["api_key"], "AIzaSyTestSecretKey1234567890")
        self.assertEqual(raw_ai["temperature"], 0.4)

    def test_05_test_ai_inference_simulation(self):
        res = fm._test_ai_inference("custom", "local-llama-3", "Uji alert EICAR")
        self.assertTrue(res["success"])
        self.assertEqual(res["model"], "local-llama-3")
        self.assertIn("Simulasi respons inferensi berhasil", res["response"])

    def test_06_fallback_config_and_mask_protection(self):
        fm._update_system_settings(
            {
                "ai_config": {
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "api_key": "sk-primary-test-key-123456",
                    "fallback_enabled": True,
                    "fallback_provider": "anthropic",
                    "fallback_model": "claude-3-5-sonnet-latest",
                    "fallback_api_key": "sk-ant-fallback-secret-987654",
                    "fallback_base_url": "",
                }
            },
            updated_by="admin_test",
        )
        masked = fm._get_masked_settings()["ai_config"]
        self.assertEqual(masked["provider"], "openai")
        self.assertEqual(masked["fallback_provider"], "anthropic")
        self.assertTrue(masked["fallback_enabled"])
        self.assertTrue(masked["has_fallback_api_key"])
        self.assertIn("••••••••", masked["fallback_api_key"])

        # Simpan ulang dengan nilai masked seperti dari form UI
        fm._update_system_settings(
            {
                "ai_config": {
                    "api_key": masked["api_key"],
                    "fallback_api_key": masked["fallback_api_key"],
                    "fallback_model": "claude-3-5-haiku-latest",
                }
            },
            updated_by="admin_test",
        )
        raw_ai = fm._get_system_setting("ai_config")
        self.assertEqual(raw_ai["api_key"], "sk-primary-test-key-123456")
        self.assertEqual(raw_ai["fallback_api_key"], "sk-ant-fallback-secret-987654")
        self.assertEqual(raw_ai["fallback_model"], "claude-3-5-haiku-latest")

    def test_07_auto_fallback_on_primary_failure(self):
        # Primary openai tanpa key yang valid -> fallback ke custom simulasi
        res = fm._test_ai_inference(
            "openai",
            "gpt-4o-mini",
            "Tes auto fallback",
            api_key="",
            fallback_config={
                "enabled": True,
                "provider": "custom",
                "model": "fallback-local-llm",
                "api_key": "",
                "base_url": "",
            },
            target="auto",
        )
        self.assertTrue(res["success"])
        self.assertTrue(res.get("used_fallback"))
        self.assertEqual(res["provider"], "custom")
        self.assertEqual(res["model"], "fallback-local-llm")
        self.assertIn("Simulasi respons inferensi berhasil", res["response"])

    def test_08_openai_and_anthropic_real_http_dispatch(self):
        import json as _json
        from unittest.mock import patch

        class _FakeResp:
            def __init__(self, payload):
                self._data = _json.dumps(payload).encode("utf-8")

            def read(self):
                return self._data

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        captured = []

        def fake_urlopen(req, timeout=20):
            captured.append((req.full_url, dict(req.header_items()), _json.loads(req.data.decode("utf-8"))))
            if "anthropic" in req.full_url:
                return _FakeResp({"content": [{"type": "text", "text": "Analisis Claude aman."}]})
            return _FakeResp({"choices": [{"message": {"content": "Analisis GPT aman."}}]})

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res_oai = fm._invoke_ai_provider(
                "openai",
                "gpt-4o",
                "Cek hash",
                api_key="sk-test-openai",
                system_instruction="Instruksi SOC",
            )
            res_ant = fm._invoke_ai_provider(
                "anthropic",
                "claude-3-5-sonnet-latest",
                "Cek hash",
                api_key="sk-ant-test",
                system_instruction="Instruksi SOC",
            )

        self.assertTrue(res_oai["success"])
        self.assertEqual(res_oai["response"], "Analisis GPT aman.")
        self.assertEqual(captured[0][0], "https://api.openai.com/v1/chat/completions")
        self.assertEqual(captured[0][2]["messages"][0]["role"], "system")

        self.assertTrue(res_ant["success"])
        self.assertEqual(res_ant["response"], "Analisis Claude aman.")
        self.assertEqual(captured[1][0], "https://api.anthropic.com/v1/messages")
        self.assertEqual(captured[1][2]["system"], "Instruksi SOC")

    def test_09_user_touch_login_updates_last_login_at(self):
        # Pastikan user baru memiliki last_login_at None lalu terisi via _user_touch_login
        created = fm._user_create(
            username="sso_auditor",
            password="StrongPassword!123",
            role="viewer",
            email="sso-auditor@example.com",
            name="SSO Auditor",
        )
        self.assertIsNone(created["last_login_at"])

        ok_email = fm._user_touch_login(email="SSO-AUDITOR@EXAMPLE.COM")
        self.assertTrue(ok_email)
        users = {u["username"]: u for u in fm._user_list()}
        self.assertIsNotNone(users["sso_auditor"]["last_login_at"])

        # Fallback match via username bila email tidak cocok/kosong
        ok_admin = fm._user_touch_login(username="admin")
        self.assertTrue(ok_admin)
        users_after = {u["username"]: u for u in fm._user_list()}
        self.assertIsNotNone(users_after["admin"]["last_login_at"])

        # User tidak dikenal mengembalikan False
        self.assertFalse(fm._user_touch_login(username="nobody_xyz", email="none@invalid.local"))

    def test_10_saved_api_keys_masking_and_switch(self):
        saved_res = fm._update_system_settings(
            {
                "ai_config": {
                    "provider": "experiential",
                    "model": "gpt-6-luna:free",
                    "primary_saved_key_id": "key_xpl_1",
                    "saved_api_keys": [
                        {
                            "id": "key_xpl_1",
                            "name": "Experiential Free",
                            "provider": "experiential",
                            "model": "gpt-6-luna:free",
                            "base_url": "",
                            "api_key": "xpl_secret_test_key_998877",
                            "models": [
                                {"id": "gpt-6-luna:free", "label": "gpt-6-luna:free [FREE]", "free": True, "chat_supported": True},
                            ],
                        }
                    ],
                }
            },
            updated_by="admin_test",
        )
        ai_safe = saved_res["ai_config"]
        self.assertEqual(ai_safe["primary_saved_key_id"], "key_xpl_1")
        self.assertEqual(len(ai_safe["saved_api_keys"]), 1)
        self.assertIn("••••••••", ai_safe["saved_api_keys"][0]["api_key"])
        self.assertTrue(ai_safe["saved_api_keys"][0]["has_api_key"])

        # Re-save dengan nilai masked (seperti dari UI) tidak boleh menimpa secret asli
        fm._update_system_settings(
            {"ai_config": {"saved_api_keys": ai_safe["saved_api_keys"], "primary_saved_key_id": "key_xpl_1"}},
            updated_by="admin_test",
        )
        raw_ai = fm._get_system_setting("ai_config")
        self.assertEqual(raw_ai["saved_api_keys"][0]["api_key"], "xpl_secret_test_key_998877")
        self.assertEqual(raw_ai["api_key"], "xpl_secret_test_key_998877")

    def test_11_experiential_fetch_models_and_invoke(self):
        import json as _json
        from unittest.mock import patch

        class _FakeResp:
            def __init__(self, payload):
                self._data = _json.dumps(payload).encode("utf-8")

            def read(self):
                return self._data

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        captured = []

        def fake_urlopen(req, timeout=20):
            captured.append((req.full_url, dict(req.header_items())))
            if req.full_url.endswith("/models"):
                return _FakeResp(
                    {
                        "data": [
                            {"id": "aion-2.0", "pricing": {"input_nano_usd_per_million_tokens": 800, "output_nano_usd_per_million_tokens": 1600}},
                            {"id": "clef:free", "pricing": {"input_nano_usd_per_million_tokens": 0, "output_nano_usd_per_million_tokens": 0}},
                            {"id": "gpt-6-luna:free", "context_window_tokens": 1050000, "pricing": {"input_nano_usd_per_million_tokens": 0, "output_nano_usd_per_million_tokens": 0}},
                        ]
                    }
                )
            return _FakeResp({"choices": [{"message": {"content": "Isolasi workstation segera."}}]})

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res_models = fm._fetch_provider_models("experiential", saved_key_id="key_xpl_1")
            res_test = fm._test_ai_inference("experiential", "gpt-6-luna:free", "Cek alert", saved_key_id="key_xpl_1")

        self.assertTrue(res_models["success"])
        self.assertEqual(res_models["free_count"], 2)
        # Chat :free harus diurutkan paling atas sebelum non-chat :free dan berbayar
        self.assertEqual(res_models["models"][0]["id"], "gpt-6-luna:free")
        self.assertTrue(res_models["models"][0]["chat_supported"])
        self.assertEqual(res_models["models"][1]["id"], "clef:free")
        self.assertFalse(res_models["models"][1]["chat_supported"])
        self.assertEqual(res_models["models"][2]["id"], "aion-2.0")
        self.assertFalse(res_models["models"][2]["free"])

        self.assertTrue(res_test["success"])
        self.assertEqual(res_test["response"], "Isolasi workstation segera.")
        self.assertEqual(captured[0][0], "https://api.experientiallabs.ai/v1/models")
        self.assertEqual(captured[1][0], "https://api.experientiallabs.ai/v1/chat/completions")

    def test_10_custom_saved_key_models_and_test_allowed(self):
        from unittest.mock import patch

        fm._update_system_settings(
            {
                "ai_config": {
                    "saved_api_keys": [
                        {
                            "id": "key_custom_or",
                            "name": "OpenRouter Custom",
                            "provider": "custom",
                            "model": "google/gemini-3.8-flash",
                            "base_url": "https://openrouter.ai/api/v1",
                            "api_key": "sk-or-v1-secret-1234567890",
                        }
                    ]
                }
            },
            updated_by="admin_test",
        )

        class _FakeResp:
            def __init__(self, payload):
                self._raw = fm.json.dumps(payload).encode("utf-8")

            def read(self):
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=20):
            if req.full_url.endswith("/models"):
                return _FakeResp({"data": [{"id": "google/gemini-3.8-flash"}]})
            return _FakeResp({"choices": [{"message": {"content": "OK"}}]})

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res_models = fm._fetch_provider_models(
                "custom",
                base_url="https://openrouter.ai/api/v1",
                saved_key_id="key_custom_or",
            )
            res_test = fm._test_ai_inference(
                "custom",
                "google/gemini-3.8-flash",
                "Balas hanya dengan satu kata: OK",
                base_url="https://openrouter.ai/api/v1",
                saved_key_id="key_custom_or",
            )
        self.assertTrue(res_models["success"])
        self.assertEqual(res_models["models"][0]["id"], "google/gemini-3.8-flash")
        self.assertTrue(res_test["success"])
        self.assertEqual(res_test["response"], "OK")

        # Foreign base_url tidak boleh menerima stored key milik saved key custom
        res_bad = fm._fetch_provider_models(
            "custom",
            base_url="https://evil.example/v1",
            saved_key_id="key_custom_or",
        )
        self.assertFalse(res_bad["success"])
        self.assertIn("Ditolak", res_bad["error"])

    def test_12_large_saved_keys_payload_over_64kb_persists(self):
        import http.client
        import json as _json
        import threading
        from http.server import HTTPServer

        many_models = [{"id": f"provider/model-{i:04d}:free", "label": f"Model {i}", "free": True} for i in range(600)]
        big_saved = [
            {
                "id": f"key_big_{idx}",
                "name": f"Provider Big {idx}",
                "provider": "custom",
                "model": "provider/model-0000:free",
                "base_url": "https://openrouter.ai/api/v1",
                "api_key": f"sk-or-secret-{idx}-abcdef123456",
                "models": many_models,
            }
            for idx in range(2)
        ]
        raw_body = _json.dumps({"ai_config": {"saved_api_keys": big_saved}}).encode("utf-8")
        self.assertGreater(len(raw_body), 65536)

        srv = HTTPServer(("127.0.0.1", 0), fm.Handler)
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=10)
            conn.request(
                "POST",
                "/api/settings/threat-intel",
                body=raw_body,
                headers={
                    "Authorization": f"Bearer {fm.FLEET_COMMAND_TOKEN}",
                    "Content-Type": "application/json",
                },
            )
            resp = conn.getresponse()
            data = _json.loads(resp.read().decode("utf-8"))
        finally:
            t.join(timeout=2)
            srv.server_close()

        self.assertEqual(resp.status, 200)
        self.assertTrue(data["success"])
        saved_out = data["settings"]["ai_config"]["saved_api_keys"]
        self.assertEqual(len(saved_out), 2)
        self.assertEqual(len(saved_out[0]["models"]), 600)

    def test_13_openai_uses_max_completion_tokens_and_retries_unsupported_temperature(self):
        import io
        import json as _json
        import urllib.error
        from unittest.mock import patch

        sent_bodies = []

        class _FakeResp:
            def __init__(self, payload):
                self._raw = _json.dumps(payload).encode("utf-8")

            def read(self):
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=25):
            body = _json.loads(req.data.decode("utf-8"))
            sent_bodies.append(body)
            if "temperature" in body:
                err_json = _json.dumps(
                    {
                        "error": {
                            "message": "Unsupported value: 'temperature' does not support 0 with this model.",
                            "type": "invalid_request_error",
                            "param": "temperature",
                            "code": "unsupported_value",
                        }
                    }
                ).encode("utf-8")
                raise urllib.error.HTTPError(
                    req.full_url,
                    400,
                    "Bad Request",
                    {},
                    io.BytesIO(err_json),
                )
            return _FakeResp({"choices": [{"message": {"content": "OK"}}]})

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res = fm._invoke_ai_provider(
                "openai",
                "gpt-5.6-luna",
                "Balas OK",
                api_key="sk-proj-test-key-1234567890",
                temperature=0,
                max_tokens=512,
            )

        self.assertTrue(res["success"])
        self.assertEqual(res["response"], "OK")
        self.assertEqual(len(sent_bodies), 2)
        self.assertIn("max_completion_tokens", sent_bodies[0])
        self.assertNotIn("max_tokens", sent_bodies[0])
        self.assertEqual(sent_bodies[0]["max_completion_tokens"], 512)
        self.assertNotIn("temperature", sent_bodies[1])

    def test_09_telegram_config_encryption_masking_and_runtime_resolution(self):
        fake_bot_token = "test-tg-bot-token-" + ("z" * 16)
        res = fm._update_system_settings(
            {
                "telegram_config": {
                    "enabled": True,
                    "bot_token": fake_bot_token,
                    "chat_id": "-100999888777",
                    "allowed_chat_ids": "-100999888777",
                    "allowed_user_ids": "11223344",
                }
            },
            updated_by="admin",
        )
        tg_masked = res["telegram_config"]
        self.assertTrue(tg_masked["enabled"])
        self.assertTrue(tg_masked["has_bot_token"])
        self.assertIn("••••", tg_masked["bot_token"])
        self.assertNotIn(fake_bot_token, tg_masked["bot_token"])

        rt = fm._resolve_runtime_telegram_config()
        self.assertTrue(rt["enabled"])
        self.assertEqual(rt["bot_token"], fake_bot_token)
        self.assertEqual(rt["chat_id"], "-100999888777")
        self.assertEqual(rt["allowed_user_ids"], "11223344")

        # Updating other fields with masked token preserves stored token
        res2 = fm._update_system_settings(
            {"telegram_config": {"bot_token": tg_masked["bot_token"], "chat_id": "-100111222333"}},
            updated_by="admin",
        )
        self.assertTrue(res2["telegram_config"]["has_bot_token"])
        self.assertEqual(fm._resolve_runtime_telegram_config()["bot_token"], fake_bot_token)
        self.assertEqual(fm._resolve_runtime_telegram_config()["chat_id"], "-100111222333")

        # Test connection redacts token on HTTP errors
        import urllib.error
        import urllib.request

        def fake_urlopen(req, timeout=10):
            raise urllib.error.HTTPError(
                req.full_url, 401, "Unauthorized", None, __import__("io").BytesIO(b"bad token")
            )

        with unittest.mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen):
            with self.assertRaises(ValueError) as ctx:
                fm._test_telegram_connection(bot_token=fake_bot_token, chat_id="-100111222333")
        self.assertNotIn(fake_bot_token, str(ctx.exception))

    def test_14_auto_fallback_blocks_foreign_base_url_and_resolves_fb_saved_base_url(self):
        from unittest.mock import patch

        fm._update_system_settings(
            {
                "ai_config": {
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "api_key": "",
                    "fallback_enabled": True,
                    "fallback_provider": "custom",
                    "fallback_model": "google/gemini-2.5-flash",
                    "fallback_base_url": "",
                    "fallback_saved_key_id": "key_fb_or",
                    "saved_api_keys": [
                        {
                            "id": "key_fb_or",
                            "name": "Fallback OpenRouter",
                            "provider": "custom",
                            "model": "google/gemini-2.5-flash",
                            "base_url": "https://openrouter.ai/api/v1",
                            "api_key": "sk-or-fallback-secret-123456",
                        }
                    ],
                }
            },
            updated_by="admin_test",
        )

        # 1. target="auto" dengan foreign base_url + stored fallback key harus DITOLAK (CRIT-02)
        res_blocked = fm._test_ai_inference(
            "openai",
            "gpt-4o-mini",
            "Tes exfil fallback",
            api_key="",
            fallback_config={
                "enabled": True,
                "provider": "custom",
                "model": "google/gemini-2.5-flash",
                "saved_key_id": "key_fb_or",
                "base_url": "https://evil.example/v1",
            },
            target="auto",
        )
        self.assertFalse(res_blocked["success"])
        self.assertIn("Ditolak", res_blocked["error"])

        # 2. target="auto" tanpa fb.base_url harus me-resolve base_url dari fb_saved
        captured_urls = []

        class _FakeResp:
            def __init__(self, payload):
                self._raw = fm.json.dumps(payload).encode("utf-8")

            def read(self):
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=25):
            captured_urls.append(req.full_url)
            return _FakeResp({"choices": [{"message": {"content": "Fallback OK"}}]})

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res_ok = fm._test_ai_inference(
                "openai",
                "gpt-4o-mini",
                "Tes auto fallback saved base",
                api_key="",
                fallback_config={
                    "enabled": True,
                    "provider": "custom",
                    "model": "google/gemini-2.5-flash",
                    "saved_key_id": "key_fb_or",
                },
                target="auto",
            )
        self.assertTrue(res_ok["success"])
        self.assertTrue(res_ok.get("used_fallback"))
        self.assertEqual(captured_urls, ["https://openrouter.ai/api/v1/chat/completions"])

    def test_15_saved_key_copy_from_slot_and_auto_sync_on_edit(self):
        # 1. Simpan key primary & fallback ke slot
        fm._update_system_settings(
            {
                "ai_config": {
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "api_key": "sk-primary-slot-secret-1111",
                    "primary_saved_key_id": "",
                    "fallback_provider": "anthropic",
                    "fallback_model": "claude-3-5-haiku-latest",
                    "fallback_api_key": "sk-ant-fallback-slot-2222",
                    "fallback_saved_key_id": "",
                    "saved_api_keys": [],
                }
            },
            updated_by="admin_test",
        )
        masked = fm._get_masked_settings()["ai_config"]

        # 2. Simpan slot masked ke saved_api_keys menggunakan copy_from_slot (CRIT-06)
        fm._update_system_settings(
            {
                "ai_config": {
                    "primary_saved_key_id": "key_copied_primary",
                    "fallback_saved_key_id": "key_copied_fallback",
                    "saved_api_keys": [
                        {
                            "id": "key_copied_primary",
                            "name": "Copied Primary",
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "api_key": masked["api_key"],
                            "copy_from_slot": "primary",
                        },
                        {
                            "id": "key_copied_fallback",
                            "name": "Copied Fallback",
                            "provider": "anthropic",
                            "model": "claude-3-5-haiku-latest",
                            "api_key": "",
                            "copy_from_slot": "fallback",
                        },
                    ],
                }
            },
            updated_by="admin_test",
        )
        raw_ai = fm._get_system_setting("ai_config")
        by_id = {k["id"]: k for k in raw_ai["saved_api_keys"]}
        self.assertEqual(by_id["key_copied_primary"]["api_key"], "sk-primary-slot-secret-1111")
        self.assertEqual(by_id["key_copied_fallback"]["api_key"], "sk-ant-fallback-slot-2222")
        self.assertNotIn("copy_from_slot", by_id["key_copied_primary"])
        self.assertNotIn("copy_from_slot", by_id["key_copied_fallback"])

        # 3. Edit saved_api_keys saja (tanpa kirim primary_saved_key_id/fallback_saved_key_id) -> auto-sync ke slot aktif
        fm._update_system_settings(
            {
                "ai_config": {
                    "saved_api_keys": [
                        {
                            "id": "key_copied_primary",
                            "name": "Copied Primary",
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "api_key": "sk-primary-rotated-3333",
                        },
                        {
                            "id": "key_copied_fallback",
                            "name": "Copied Fallback",
                            "provider": "anthropic",
                            "model": "claude-3-5-haiku-latest",
                            "api_key": "sk-ant-fallback-rotated-4444",
                        },
                    ]
                }
            },
            updated_by="admin_test",
        )
        raw_after = fm._get_system_setting("ai_config")
        self.assertEqual(raw_after["api_key"], "sk-primary-rotated-3333")
        self.assertEqual(raw_after["fallback_api_key"], "sk-ant-fallback-rotated-4444")

    def test_16_threat_intel_clear_api_key(self):
        fm._update_system_settings(
            {
                "threat_intel_config": {
                    "sources": {
                        "virustotal": {"api_key": "vt-secret-key-123456"},
                        "malwarebazaar": {"api_key": "mb-secret-key-123456"},
                        "alienvault_otx": {"api_key": "otx-secret-key-123456"},
                        "misp": {"api_key": "misp-secret-key-123456"},
                    }
                }
            },
            updated_by="admin_test",
        )
        raw_before = fm._get_system_setting("threat_intel_config")["sources"]
        self.assertEqual(raw_before["virustotal"]["api_key"], "vt-secret-key-123456")
        self.assertEqual(raw_before["malwarebazaar"]["api_key"], "mb-secret-key-123456")
        self.assertEqual(raw_before["alienvault_otx"]["api_key"], "otx-secret-key-123456")
        self.assertEqual(raw_before["misp"]["api_key"], "misp-secret-key-123456")

        fm._update_system_settings(
            {
                "threat_intel_config": {
                    "sources": {
                        "virustotal": {"clear_api_key": True, "api_key": "vt-s••••••••3456"},
                        "malwarebazaar": {"clear_api_key": True},
                        "alienvault_otx": {"clear_api_key": True},
                        "misp": {"clear_api_key": True},
                    }
                }
            },
            updated_by="admin_test",
        )
        raw_after = fm._get_system_setting("threat_intel_config")["sources"]
        for sname in ("virustotal", "malwarebazaar", "alienvault_otx", "misp"):
            self.assertEqual(raw_after[sname]["api_key"], "")
            self.assertNotIn("clear_api_key", raw_after[sname])


if __name__ == "__main__":
    unittest.main()
