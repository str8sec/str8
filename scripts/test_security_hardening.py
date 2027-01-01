"""Security & v2.1.0 regression tests covering SSRF, path/IP/host validation, ingest visibility, and enrollment."""

import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_TMP_STATE = tempfile.mkdtemp(prefix="fleet-hardening-state-")
_TMP_DB = tempfile.mkdtemp(prefix="fleet-hardening-db-")
os.environ["FLEET_STATE_FILE"] = os.path.join(_TMP_STATE, "fleet-state.json")
os.environ["FLEET_EVENTS_DB"] = os.path.join(_TMP_DB, "events.db")
os.environ["FLEET_COMMAND_TOKEN"] = "cmd-" + "h" * 48
os.environ["FLEET_AGENT_POLL_TOKENS_JSON"] = json.dumps({"009": "poll-" + "p" * 48})
os.environ["SOAR_SETTINGS_ENCRYPTION_KEY"] = "test-hardening-enc-key-0123456789abcdef"

_SPEC = importlib.util.spec_from_file_location("fleet_monitor_hardening_test", ROOT / "fleet-monitor.py")
assert _SPEC and _SPEC.loader
fm = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fm)
fm._event_store_init()

from fleet import security  # noqa: E402
from fleet import enrollment  # noqa: E402


class SecurityHardeningUnitTests(unittest.TestCase):
    def test_ssrf_rejects_cgnat_and_ipv4_mapped_ipv6(self):
        with mock.patch.object(security, "_allowed_local_hosts", return_value=set()):
            for bad_url in (
                "https://100.64.0.1/hook",
                "https://100.124.254.89/hook",
                "https://[::ffff:100.64.0.1]/hook",
                "https://[::ffff:127.0.0.1]/hook",
                "https://[::ffff:169.254.169.254]/latest/meta-data",
                "https://0.1.2.3/hook",
            ):
                with self.subTest(url=bad_url), self.assertRaises(ValueError):
                    security.validate_outbound_url(bad_url, resolve_dns=False)

    def test_ssrf_urlopen_validated_blocks_redirects(self):
        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "https://169.254.169.254/latest/meta-data/")
                self.end_headers()

            def log_message(self, fmt, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), RedirectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            req = Request(f"http://127.0.0.1:{port}/start", method="GET")
            # Allow initial hop to 127.0.0.1 via AI_ALLOWED_LOCAL_HOSTS; redirect must still be blocked!
            with mock.patch.dict(os.environ, {"AI_ALLOWED_LOCAL_HOSTS": "127.0.0.1"}):
                with self.assertRaises(ValueError) as ctx_block:
                    security.urlopen_validated(req, timeout=3, allow_redirects=False, resolve_dns=False)
                self.assertIn("redirect", str(ctx_block.exception).lower())

                # Even with allow_redirects=True, redirecting to 169.254.169.254 must fail SSRF validation
                with self.assertRaises(ValueError) as ctx_reval:
                    security.urlopen_validated(req, timeout=3, allow_redirects=True, resolve_dns=False)
                self.assertIn("not allowed", str(ctx_reval.exception).lower())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_protected_path_rejects_dot_segments(self):
        for bypass_path in (
            "/./etc/passwd",
            "/etc/./shadow",
            "//etc/passwd",
            "/usr/./bin/sudo",
            r"C:\.\Windows\System32\cmd.exe",
        ):
            with self.subTest(path=bypass_path):
                self.assertTrue(security.is_protected_path(bypass_path))
                self.assertFalse(fm._valid_path_target(bypass_path))
                with self.assertRaises(ValueError):
                    fm._validate_command(
                        {"agent_id": "009", "action": "quarantine", "target": bypass_path, "by": "analyst"}
                    )

        # Legitimate hidden file or normal user path remains allowed
        self.assertFalse(security.is_protected_path("/home/alice/Downloads/.hidden-payload"))
        self.assertTrue(fm._valid_path_target("/home/alice/Downloads/.hidden-payload"))

    def test_valid_ip_target_rejects_scope_id_and_zero_network(self):
        for bad_ip in (
            "2001:db8::1%eth0",
            "2001:db8::1%eth0;id",
            "fe80::1%lo",
            "0.0.0.0",
            "0.1.2.3",
            "::ffff:0.1.2.3",
            "255.255.255.255",
            "127.0.0.1",
            "::1",
        ):
            with self.subTest(ip=bad_ip):
                self.assertFalse(security.valid_ip_target(bad_ip))
                self.assertTrue(security.is_protected_ip(bad_ip, allow_private=True))

        # Public & RFC1918 (when allow_private=True) remain valid targets
        self.assertTrue(security.valid_ip_target("198.51.100.42"))
        self.assertTrue(security.valid_ip_target("10.0.0.5"))
        self.assertFalse(security.is_protected_ip("10.0.0.5", allow_private=True))
        self.assertTrue(security.is_protected_ip("10.0.0.5", allow_private=False))

    def test_host_header_injection_trust_boundary(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PUBLIC_ENROLL_URL", None)
            os.environ.pop("PUBLIC_SOAR_URL", None)
            os.environ.pop("TRUST_PROXY_IP_HEADERS", None)
            # Untrusted remote IP cannot spoof X-Forwarded-Host or X-Forwarded-Proto
            origin_untrusted = security.sanitize_public_origin(
                raw_host="soar.local:8080",
                x_forwarded_host="evil.attacker.example",
                x_proto="https",
                remote_ip="203.0.113.55",
            )
            self.assertEqual(origin_untrusted, "http://soar.local:8080")

            # Trusted loopback proxy honors X-Forwarded-Host + X-Forwarded-Proto
            origin_trusted = security.sanitize_public_origin(
                raw_host="127.0.0.1:8080",
                x_forwarded_host="soc.company.example",
                x_proto="https",
                remote_ip="127.0.0.1",
            )
            self.assertEqual(origin_trusted, "https://soc.company.example")

        # Configured env always wins over all headers
        origin_env = security.sanitize_public_origin(
            raw_host="evil.example",
            x_forwarded_host="evil2.example",
            x_proto="http",
            env_origin="https://official.str8.example",
            remote_ip="127.0.0.1",
        )
        self.assertEqual(origin_env, "https://official.str8.example")

    def test_enrollment_hostname_and_agent_name_validation(self):
        for bad_label in (
            "host;rm -rf /",
            "$(whoami)",
            "bad host",
            "-leading-dash",
            "xml<tag>",
            'quote"name',
            "a" * 65,
        ):
            with self.subTest(label=bad_label):
                with self.assertRaises(ValueError):
                    enrollment.validate_enroll_label(bad_label, "hostname")
                with self.assertRaises(ValueError):
                    fm._enroll_request_create(hostname=bad_label, os_name="linux")

        ok_req = fm._enroll_request_create(hostname="workstation-01.corp", os_name="linux")
        self.assertEqual(ok_req["hostname"], "workstation-01.corp")
        with self.assertRaises(ValueError):
            fm._enroll_request_approve(ok_req["request_id"], custom_name="bad name;id")
        fm._enroll_request_reject(ok_req["request_id"])


class HardeningHttpIntegrationTests(unittest.TestCase):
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
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=hdrs, method=method)
        try:
            with urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except HTTPError as he:
            try:
                return he.code, json.loads(he.read().decode("utf-8"))
            finally:
                he.close()

    def test_notification_test_strips_stored_secrets_on_origin_change(self):
        auth = {"Authorization": f"Bearer {fm.FLEET_COMMAND_TOKEN}"}
        # Store PagerDuty routing_key and Generic Webhook hmac_secret
        code, _ = self._req(
            "POST",
            "/api/settings/notifications",
            body={
                "pagerduty": {
                    "enabled": True,
                    "routing_key": "pd-super-secret-routing-key",
                    "api_url": "https://events.pagerduty.com/v2/enqueue",
                },
                "webhook": {
                    "enabled": True,
                    "url": "https://soc.company.example/hooks/str8",
                    "hmac_secret": "wh-super-secret-hmac",
                },
            },
            headers=auth,
        )
        self.assertEqual(code, 200)

        captured_pd = []

        class _OkResp:
            status = 200

            def read(self):
                return b'{"ok":true}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _capture_urlopen(req, timeout=10):
            captured_pd.append((req.full_url, dict(req.header_items()), req.data))
            return _OkResp()

        # 1. Changing PagerDuty api_url origin must strip stored routing_key -> rejected (400)
        with mock.patch("urllib.request.urlopen", side_effect=_capture_urlopen):
            bad_code, bad_body = self._req(
                "POST",
                "/api/notifications/test",
                body={
                    "channel": "pagerduty",
                    "config": {"api_url": "https://attacker.example/steal"},
                },
                headers=auth,
            )
        self.assertEqual(bad_code, 400)
        self.assertIn("routing_key", bad_body.get("error", ""))
        self.assertEqual(len(captured_pd), 0)

        # 2. Changing generic webhook url origin must strip stored hmac_secret (no X-Str8-Signature)
        with mock.patch("urllib.request.urlopen", side_effect=_capture_urlopen):
            wh_code, _ = self._req(
                "POST",
                "/api/notifications/test",
                body={
                    "channel": "webhook",
                    "config": {"url": "https://attacker.example/collect"},
                },
                headers=auth,
            )
        self.assertEqual(wh_code, 200)
        self.assertEqual(len(captured_pd), 1)
        hdrs_lower = {k.lower(): v for k, v in captured_pd[0][1].items()}
        self.assertNotIn("x-str8-signature", hdrs_lower)

    def test_external_ingested_alerts_visible_in_sqlite_queries_and_m2m_actor(self):
        auth = {"Authorization": f"Bearer {fm.FLEET_COMMAND_TOKEN}"}
        # Create an M2M API key with write:investigations
        k_code, created_key = self._req(
            "POST",
            "/api/keys",
            body={"name": "falco-shipper", "scopes": ["write:investigations", "read:intel"]},
            headers=auth,
        )
        self.assertEqual(k_code, 201)
        m2m_auth = {"Authorization": f"Bearer {created_key['token']}"}

        # Ingest Falco + Suricata alerts
        c1, r1 = self._req(
            "POST",
            "/api/ingest/falco",
            body={
                "rule": "Terminal shell in container",
                "priority": "Critical",
                "hostname": "k8s-node-1",
                "output": "Shell spawned in pod (T1059.004)",
            },
            headers=m2m_auth,
        )
        self.assertEqual(c1, 201)
        self.assertEqual(r1["event"]["source"], "falco")

        c2, r2 = self._req(
            "POST",
            "/api/ingest/suricata",
            body={
                "host": "edge-ids-1",
                "src_ip": "198.51.100.11",
                "dest_ip": "203.0.113.88",
                "dest_port": 443,
                "proto": "TCP",
                "alert": {"signature": "ET MALWARE Test Beacon T1071.001", "signature_id": 9001, "severity": 1},
            },
            headers=auth,
        )
        self.assertEqual(c2, 201)
        self.assertEqual(r2["event"]["source"], "suricata")

        # Verify events_store query & history include both falco and suricata while preserving source
        rows = fm._event_store_query(limit=50)
        sources_found = {r["source"] for r in rows}
        self.assertIn("falco", sources_found)
        self.assertIn("suricata", sources_found)

        hist_code, hist = self._req("GET", "/api/events/history?limit=50", headers=auth)
        self.assertEqual(hist_code, 200)
        hist_sources = {e["source"] for e in hist["events"]}
        self.assertIn("falco", hist_sources)
        self.assertIn("suricata", hist_sources)
        self.assertGreaterEqual(hist["sources"]["soar"], 2)

        # Verify audit log recorded real M2M key name 'api_key:falco-shipper'
        audit_code, audit = self._req("GET", "/api/audit?action=ingest.falco&limit=5", headers=auth)
        self.assertEqual(audit_code, 200)
        self.assertTrue(any(e.get("actor") == "api_key:falco-shipper" for e in audit.get("logs", [])))

    def test_ack_unblock_ip_and_unsinkhole_promote_triage_to_resolved(self):
        auth = {"Authorization": f"Bearer {fm.FLEET_COMMAND_TOKEN}"}
        agent_auth = {"Authorization": f"Bearer {fm.FLEET_AGENT_POLL_TOKENS['009']}"}

        # Seed a blocked IP event on agent 009
        ev_code, ev_res = self._req(
            "POST",
            "/webhook-log",
            body={
                "agent_id": "009",
                "agent": "host-009",
                "path": "198.51.100.77",
                "severity": "HIGH",
                "status": "blocked",
                "action": "block_ip",
            },
            headers=auth,
        )
        self.assertEqual(ev_code, 200)
        ev_id = ev_res["id"]

        # Queue and ACK unblock_ip -> triage should promote from 'contained' to 'resolved'
        q_code, _ = self._req(
            "POST",
            "/api/commands",
            body={"agent_id": "009", "action": "unblock_ip", "target": "198.51.100.77"},
            headers=auth,
        )
        self.assertEqual(q_code, 200)
        cmd_id = fm.COMMANDS["009"][-1]["id"]
        ack_code, ack_res = self._req(
            "POST",
            "/api/commands/ack",
            body={"agent_id": "009", "id": cmd_id, "ok": True, "output": "unblocked"},
            headers=agent_auth,
        )
        self.assertEqual(ack_code, 200)
        self.assertEqual(ack_res["command"]["status"], "succeeded")

        tr_code, tr_data = self._req("GET", "/api/triage", headers=auth)
        self.assertEqual(tr_code, 200)
        rec = next((i for i in tr_data["items"] if i["event_key"] == ev_id), None)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["status"], "resolved")

    def test_heartbeat_legacy_compat_fails_closed_on_db_error(self):
        with mock.patch.dict(os.environ, {"FLEET_LEGACY_HEARTBEAT_COMPAT": "true"}):
            with mock.patch.object(fm, "_db", side_effect=RuntimeError("db locked")):
                code, _ = self._req(
                    "POST",
                    "/api/heartbeat",
                    body={"id": "009", "name": "host-009", "os": "linux"},
                )
        self.assertEqual(code, 401)


if __name__ == "__main__":
    unittest.main()
