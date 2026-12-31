import hashlib
import hmac
import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import HTTPServer
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

os.environ.setdefault(
    "FLEET_STATE_FILE",
    os.path.join(tempfile.mkdtemp(prefix="fleet-notif-state-"), "fleet-state.json"),
)
os.environ.setdefault(
    "FLEET_EVENTS_DB",
    os.path.join(tempfile.mkdtemp(prefix="fleet-notif-events-"), "events.db"),
)
os.environ["FLEET_COMMAND_TOKEN"] = "command-" + "n" * 48
os.environ["FLEET_AGENT_POLL_TOKENS_JSON"] = json.dumps({"009": "poll-" + "m" * 48})
os.environ["SOAR_SETTINGS_ENCRYPTION_KEY"] = "test-notif-encryption-key-2026-abcdef"

MODULE_PATH = Path(__file__).with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor_notif_test", MODULE_PATH)
assert SPEC and SPEC.loader
fm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fm)
fm._event_store_init()

from fleet import notifications as notif  # noqa: E402


class NotificationFormattersAndDispatchTests(unittest.TestCase):
    SAMPLE_ALERT = {
        "title": "Suspicious macro document detected",
        "severity": "HIGH",
        "agent_id": "009",
        "agent_name": "workstation-finance",
        "target": "/home/alice/Downloads/invoice.docm",
        "hash": "a" * 64,
        "did": "deadbeef12345678",
        "rule_id": "100022",
        "tier": "T3_HITL",
        "status": "pending_hitl",
        "summary": "OOXML VBA macro stream detected locally.",
        "hitl": True,
        "action_kind": "quarantine",
    }

    def test_formatters_produce_expected_provider_schemas(self):
        slack = notif.format_slack_payload(self.SAMPLE_ALERT, interactive_hitl=True)
        action_blocks = [b for b in slack["blocks"] if b["type"] == "actions"]
        self.assertEqual(len(action_blocks), 1)
        action_ids = [el["action_id"] for el in action_blocks[0]["elements"]]
        self.assertEqual(
            action_ids,
            ["str8_hitl_quarantine", "str8_hitl_acknowledged", "str8_hitl_false_positive"],
        )

        discord = notif.format_discord_payload(self.SAMPLE_ALERT)
        self.assertEqual(discord["embeds"][0]["color"], notif.DISCORD_SEVERITY_COLOR["HIGH"])
        self.assertIn("HIGH", discord["embeds"][0]["title"])

        teams = notif.format_teams_payload(self.SAMPLE_ALERT)
        self.assertEqual(
            teams["attachments"][0]["contentType"],
            "application/vnd.microsoft.card.adaptive",
        )

        pd = notif.format_pagerduty_payload(self.SAMPLE_ALERT, "pd-routing-key-123")
        self.assertEqual(pd["routing_key"], "pd-routing-key-123")
        self.assertEqual(pd["event_action"], "trigger")
        self.assertEqual(pd["payload"]["severity"], "error")

        wh = notif.format_generic_webhook_payload(self.SAMPLE_ALERT)
        self.assertEqual(wh["event_type"], "str8.alert")
        sig = notif.sign_webhook_body(b'{"a":1}', "super-secret")
        self.assertTrue(sig.startswith("sha256="))

    def test_dispatch_respects_severity_threshold_and_signs_generic_webhook(self):
        captured = []

        class _FakeResp:
            status = 200

            def read(self):
                return b'{"ok":true}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _fake_urlopen(req, timeout=10):
            captured.append((req.full_url, dict(req.header_items()), req.data))
            return _FakeResp()

        cfg = {
            "slack": {
                "enabled": True,
                "webhook_url": "https://hooks.slack.com/services/T000/B000/XXXX",
                "min_severity": "MEDIUM",
                "interactive_hitl": True,
            },
            "pagerduty": {
                "enabled": True,
                "routing_key": "rk-test-123",
                "min_severity": "CRITICAL",
            },
            "webhook": {
                "enabled": True,
                "url": "https://soc.example.com/hooks/str8",
                "hmac_secret": "wh-secret-xyz",
                "min_severity": "HIGH",
            },
        }
        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            res = notif.dispatch_alert(cfg, self.SAMPLE_ALERT, resolve_dns=False)

        self.assertTrue(res["ok"])
        self.assertEqual(res["sent"], 2)
        self.assertEqual(res["skipped"], 3)  # discord disabled, teams disabled, pagerduty below CRITICAL
        self.assertEqual(len(captured), 2)
        wh_req = [c for c in captured if "soc.example.com" in c[0]][0]
        hdrs_lower = {k.lower(): v for k, v in wh_req[1].items()}
        expected_sig = notif.sign_webhook_body(wh_req[2], "wh-secret-xyz")
        self.assertEqual(hdrs_lower.get("x-str8-signature"), expected_sig)

    def test_ssrf_blocks_private_and_loopback_webhook_urls(self):
        with self.assertRaises(ValueError):
            notif.send_channel_alert(
                "slack",
                {"webhook_url": "http://127.0.0.1:9999/hook"},
                self.SAMPLE_ALERT,
                resolve_dns=False,
            )
        with self.assertRaises(ValueError):
            notif.send_channel_alert(
                "webhook",
                {"url": "https://169.254.169.254/latest/meta-data/"},
                self.SAMPLE_ALERT,
                resolve_dns=False,
            )

    def test_slack_signature_verification_and_replay_guard(self):
        secret = "slack-signing-secret-12345"
        now = 1_700_000_000
        body = b"payload=%7B%7D"
        ts = str(now)
        good_sig = "v0=" + hmac.new(
            secret.encode("utf-8"),
            f"v0:{ts}:{body.decode()}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        ok, err = notif.verify_slack_signature(body, ts, good_sig, secret, now=now)
        self.assertTrue(ok, err)

        ok_bad, _ = notif.verify_slack_signature(body, ts, "v0=deadbeef", secret, now=now)
        self.assertFalse(ok_bad)

        ok_old, _ = notif.verify_slack_signature(body, str(now - 600), good_sig, secret, now=now)
        self.assertFalse(ok_old)

        ok_nosec, _ = notif.verify_slack_signature(body, ts, good_sig, "", now=now)
        self.assertFalse(ok_nosec)


class NotificationHttpRoutesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), fm.Handler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _req(self, method, path, body=None, headers=None):
        hdrs = dict(headers or {})
        data = None
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            data = body
        req = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=hdrs, method=method)
        try:
            with urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except HTTPError as he:
            return he.code, json.loads(he.read().decode("utf-8"))

    def test_save_notification_settings_and_slack_interactive_hitl_flow(self):
        auth = {"Authorization": f"Bearer {fm.FLEET_COMMAND_TOKEN}"}
        signing_secret = "slack-test-secret-0123456789abcdef"

        code, saved = self._req(
            "POST",
            "/api/settings/notifications",
            body={
                "updated_by": "test-admin",
                "slack": {
                    "enabled": True,
                    "webhook_url": "https://hooks.slack.com/services/T111/B222/SECRETTOKEN",
                    "signing_secret": signing_secret,
                    "min_severity": "MEDIUM",
                    "interactive_hitl": True,
                },
            },
            headers=auth,
        )
        self.assertEqual(code, 200)
        self.assertTrue(saved["success"])
        slack_masked = saved["notification_channels_config"]["slack"]
        self.assertTrue(slack_masked["has_webhook_url"])
        self.assertTrue(slack_masked["has_signing_secret"])
        self.assertIn("•", slack_masked["signing_secret"])

        # Runtime config must decrypt secret cleanly
        runtime_cfg = fm._resolve_runtime_notifications_config()
        self.assertEqual(runtime_cfg["slack"]["signing_secret"], signing_secret)

        # Build valid Slack interactive callback payload
        slack_payload = {
            "type": "block_actions",
            "user": {"id": "U999", "username": "ravi.analyst"},
            "actions": [
                {
                    "action_id": "str8_hitl_quarantine",
                    "value": json.dumps(
                        {
                            "did": "abcd1234efgh5678",
                            "hash": "f" * 64,
                            "agent_id": "009",
                            "action": "quarantine",
                        }
                    ),
                }
            ],
        }
        raw_form = urlencode({"payload": json.dumps(slack_payload)}).encode("utf-8")

        # Unsigned request must be rejected fail-closed (401)
        bad_code, _ = self._req(
            "POST",
            "/api/integrations/slack/interact",
            body=raw_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(bad_code, 401)

        # Signed request resolves HITL and queues quarantine command on agent 009
        ts = str(int(time.time()))
        sig = "v0=" + hmac.new(
            signing_secret.encode("utf-8"),
            f"v0:{ts}:{raw_form.decode()}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        fake_resolved = (
            200,
            {
                "ok": True,
                "duplicate": False,
                "action": "quarantine",
                "agent_id": "009",
                "filepath": "/home/alice/Downloads/malware.exe",
                "hash": "f" * 64,
                "did": "abcd1234efgh5678",
            },
        )
        fm.COMMANDS.pop("009", None)
        with mock.patch.object(fm._fleet_soc, "resolve_hitl_decision", return_value=fake_resolved):
            ok_code, ok_resp = self._req(
                "POST",
                "/api/integrations/slack/interact",
                body=raw_form,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-Slack-Request-Timestamp": ts,
                    "X-Slack-Signature": sig,
                },
            )

        self.assertEqual(ok_code, 200)
        self.assertTrue(ok_resp["replace_original"])
        self.assertIn("quarantine", ok_resp["text"])
        self.assertIn("slack:ravi.analyst", ok_resp["text"])
        queued = fm.COMMANDS.get("009", [])
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["action"], "quarantine")
        self.assertEqual(queued[0]["target"], "/home/alice/Downloads/malware.exe")


if __name__ == "__main__":
    unittest.main()
