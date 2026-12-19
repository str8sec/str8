#!/usr/bin/env python3
"""Unit tests untuk scripts/tg-callback-poller.py."""

import importlib.util
import os
import unittest
from unittest.mock import MagicMock, patch
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, "tg-callback-poller.py")
SPEC = importlib.util.spec_from_file_location("tg_callback_poller", MODULE_PATH)
poller = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(poller)


class TestTgCallbackPoller(unittest.TestCase):
    def setUp(self):
        poller.ALLOWED_CHAT_IDS = {"222"}
        poller.ALLOWED_USER_IDS = set()

    def test_forward_success(self):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        with patch("urllib.request.urlopen", return_value=mock_resp):
            res = poller.forward({"update_id": 101, "callback_query": {}}, webhook_url="http://test-webhook")
            self.assertTrue(res)

    def test_forward_failure_network(self):
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("connection refused")):
            res = poller.forward({"update_id": 101, "callback_query": {}}, webhook_url="http://test-webhook")
            self.assertFalse(res)

    def test_forward_failure_non_2xx(self):
        mock_resp = MagicMock()
        mock_resp.status = 502
        mock_resp.__enter__.return_value = mock_resp
        with patch("urllib.request.urlopen", return_value=mock_resp):
            res = poller.forward({"update_id": 101, "callback_query": {}}, webhook_url="http://test-webhook")
            self.assertFalse(res)

    def test_process_updates_all_success(self):
        updates = [
            {"update_id": 101, "callback_query": {"id": "cq1", "message": {"chat": {"id": 222}}}},
            {"update_id": 102, "callback_query": {"id": "cq2", "message": {"chat": {"id": 222}}}},
        ]
        with patch.object(poller, "forward", return_value=True) as mock_fwd:
            offset, count, failed = poller.process_updates(updates)
            self.assertEqual(offset, 103)
            self.assertEqual(count, 2)
            self.assertFalse(failed)
            self.assertEqual(mock_fwd.call_count, 2)

    def test_process_updates_stops_and_retains_offset_on_failure(self):
        updates = [
            {"update_id": 201, "callback_query": {"id": "cq1", "message": {"chat": {"id": 222}}}},
            {"update_id": 202, "callback_query": {"id": "cq2", "message": {"chat": {"id": 222}}}},
            {"update_id": 203, "callback_query": {"id": "cq3", "message": {"chat": {"id": 222}}}},
        ]

        def side_effect(upd, webhook_url=None):
            return upd["update_id"] == 201  # 201 sukses, 202 gagal

        with patch.object(poller, "forward", side_effect=side_effect) as mock_fwd:
            offset, count, failed = poller.process_updates(updates, failure_counts={})
            # Offset harus tertahan di 202 agar Telegram tidak menghapusnya
            self.assertEqual(offset, 202)
            self.assertEqual(count, 1)
            self.assertTrue(failed)
            self.assertEqual(mock_fwd.call_count, 2)

    def test_process_updates_dead_letters_after_max_retries(self):
        updates = [
            {"update_id": 202, "callback_query": {"id": "cq2", "message": {"chat": {"id": 222}}}},
            {"update_id": 203, "callback_query": {"id": "cq3", "message": {"chat": {"id": 222}}}},
        ]
        counts = {}
        with patch.object(poller, "forward", side_effect=lambda u, webhook_url=None: u["update_id"] == 203):
            # Percobaan 1 & 2 menahan offset di 202
            off1, _, fail1 = poller.process_updates(updates, failure_counts=counts, max_retries=3)
            self.assertEqual(off1, 202)
            self.assertTrue(fail1)
            off2, _, fail2 = poller.process_updates(updates, failure_counts=counts, max_retries=3)
            self.assertEqual(off2, 202)
            self.assertTrue(fail2)
            # Percobaan 3 men-dead-letter 202 dan lanjut memproses 203
            off3, cnt3, fail3 = poller.process_updates(updates, failure_counts=counts, max_retries=3)
            self.assertEqual(off3, 204)
            self.assertEqual(cnt3, 2)
            self.assertFalse(fail3)

    def test_sender_allowlist_rejects_unauthorized_chat(self):
        updates = [
            {
                "update_id": 401,
                "callback_query": {"id": "cq1", "from": {"id": 999}, "message": {"chat": {"id": 111}}},
            },
            {
                "update_id": 402,
                "callback_query": {"id": "cq2", "from": {"id": 777}, "message": {"chat": {"id": 222}}},
            },
        ]
        with patch.object(poller, "forward", return_value=True) as mock_fwd:
            off, cnt, failed = poller.process_updates(
                updates,
                failure_counts={},
                allowed_chats={"222"},
                allowed_users={"777"},
            )
            self.assertEqual(off, 403)
            self.assertEqual(cnt, 2)
            self.assertFalse(failed)
            self.assertEqual(mock_fwd.call_count, 1)

    def test_sanitize_error_redacts_bot_token(self):
        self.assertNotIn("123456:SECRET_ABC", poller._sanitize_error("https://api.telegram.org/bot123456:SECRET_ABC/getUpdates"))

    def test_sender_allowlist_fail_closed_when_empty(self):
        updates = [
            {
                "update_id": 501,
                "callback_query": {"id": "cq1", "from": {"id": 777}, "message": {"chat": {"id": 222}}},
            }
        ]
        with patch.object(poller, "forward", return_value=True) as mock_fwd:
            off, cnt, failed = poller.process_updates(
                updates,
                failure_counts={},
                allowed_chats=set(),
                allowed_users=set(),
            )
            self.assertEqual(off, 502)
            self.assertEqual(cnt, 1)
            self.assertFalse(failed)
            self.assertEqual(mock_fwd.call_count, 0)

    def test_process_updates_skips_non_callback(self):
        updates = [
            {"update_id": 301, "message": {"text": "hello"}},
            {"update_id": 302, "callback_query": {"id": "cq1", "message": {"chat": {"id": 222}}}},
        ]
        with patch.object(poller, "forward", return_value=True) as mock_fwd:
            offset, count, failed = poller.process_updates(updates)
            self.assertEqual(offset, 303)
            self.assertEqual(count, 2)
            self.assertFalse(failed)
            self.assertEqual(mock_fwd.call_count, 1)

    def test_empty_updates(self):
        offset, count, failed = poller.process_updates([])
        self.assertIsNone(offset)
        self.assertEqual(count, 0)
        self.assertFalse(failed)

    def test_resolve_webhook_url_and_secret_precedence(self):
        self.assertEqual(
            poller._resolve_webhook_url({}),
            "http://127.0.0.1:5678/webhook/tg-callback",
        )
        self.assertEqual(
            poller._resolve_webhook_url({"SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700/"}),
            "http://127.0.0.1:7700/webhook/tg-callback",
        )
        self.assertEqual(
            poller._resolve_webhook_url({
                "SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700",
                "SOAR_FLOW_WEBHOOK_URL": "http://127.0.0.1:7700/custom-cb",
            }),
            "http://127.0.0.1:7700/custom-cb",
        )
        self.assertEqual(
            poller._resolve_webhook_secret({
                "SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700",
                "SOAR_WEBHOOK_SECRET": "sec1",
                "N8N_WEBHOOK_SECRET": "sec2",
            }),
            "sec1",
        )
        self.assertEqual(
            poller._resolve_webhook_secret({
                "SOAR_FLOW_BASE_URL": "",
                "SOAR_WEBHOOK_SECRET": "sec1",
                "N8N_WEBHOOK_SECRET": "sec2",
            }),
            "sec2",
        )
        self.assertEqual(
            poller._resolve_webhook_secret({"N8N_WEBHOOK_SECRET": "sec2"}),
            "sec2",
        )
        self.assertEqual(
            poller._resolve_webhook_url({
                "ORCHESTRATOR_ENGINE": "n8n",
                "SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700",
                "N8N_WEBHOOK": "http://127.0.0.1:5678/webhook/tg-callback",
            }),
            "http://127.0.0.1:5678/webhook/tg-callback",
        )
        self.assertEqual(
            poller._resolve_webhook_secret({
                "ORCHESTRATOR_ENGINE": "n8n",
                "SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700",
                "SOAR_WEBHOOK_SECRET": "sec1",
                "N8N_WEBHOOK_SECRET": "sec2",
            }),
            "sec2",
        )

    def test_resolve_live_telegram_settings_clears_allowlist_when_runtime_empties_it(self):
        poller.ALLOWED_CHAT_IDS = {"222"}
        poller.ALLOWED_USER_IDS = {"999"}
        with patch.object(
            poller,
            "fetch_runtime_telegram",
            return_value={"bot_token": "tok-new", "chat_id": "", "allowed_chat_ids": "", "allowed_user_ids": ""},
        ):
            tok, chats, users = poller.resolve_live_telegram_settings()
        self.assertEqual(tok, "tok-new")
        self.assertEqual(chats, set())
        self.assertEqual(users, set())


if __name__ == "__main__":
    unittest.main()
