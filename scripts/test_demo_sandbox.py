import datetime
import importlib.util
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "demo-sandbox.py"
_SPEC = importlib.util.spec_from_file_location("demo_sandbox", SCRIPT_PATH)
assert _SPEC and _SPEC.loader
demo = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(demo)


class TestDemoSandbox(unittest.TestCase):
    def test_parse_env_file_handles_quotes_comments_and_export(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / ".env"
            p.write_text(
                '# comment\n'
                'FLEET_COMMAND_TOKEN="tok-123"\n'
                "export ALERT_LOG_TOKEN='alert-456'\n"
                "PLAIN=abc\n",
                encoding="utf-8",
            )
            parsed = demo.parse_env_file(p)
            self.assertEqual(parsed["FLEET_COMMAND_TOKEN"], "tok-123")
            self.assertEqual(parsed["ALERT_LOG_TOKEN"], "alert-456")
            self.assertEqual(parsed["PLAIN"], "abc")

    def test_build_sandbox_payloads_cover_all_five_scenarios(self):
        fixed_now = datetime.datetime(2027, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
        agents = demo.build_sandbox_agents(now=fixed_now)
        events, decisions = demo.build_sandbox_scenarios(now=fixed_now)
        ingests = demo.build_sandbox_ingests(now=fixed_now)

        self.assertEqual(len(agents), 2)
        self.assertEqual(len(events), 5)
        self.assertEqual(len(ingests), 1)
        self.assertEqual(len(decisions), 2)
        self.assertEqual(events[0]["hash"], demo.EICAR_SHA256)
        self.assertEqual(events[0]["status"], "quarantined")
        self.assertEqual(events[2]["rule_id"], "110002")
        self.assertIn("example.invalid", events[3]["url"])
        self.assertEqual(events[4]["action"], "block_ip")
        self.assertEqual(ingests[0][0], "suricata")
        self.assertTrue(all(d["hitl"] is True for d in decisions))

        # Quarantine manifest schema must match sync_agent_quarantine_manifest
        q_item = agents[0]["quarantined_files"][0]
        self.assertEqual(q_item["original"], "/home/sandbox/Downloads/eicar-demo.com")
        self.assertEqual(q_item["quarantined"], "/home/sandbox/.soar-quarantine/sandbox-q-eicar-01.quar")
        self.assertIsInstance(q_item["timestamp"], (int, float))
        self.assertEqual(q_item["timestamp"], int(fixed_now.timestamp()))
        self.assertNotIn("original_path", q_item)
        self.assertNotIn("quarantine_path", q_item)
        self.assertNotIn("quarantined_at", q_item)

        # HITL pending decision schema must match alert-log /decision/pending
        for dec in decisions:
            self.assertTrue(dec.get("filepath"), "decision must include non-empty filepath")
            self.assertNotIn("path", dec)

    def test_resolve_scenarios_rejects_unknown_name(self):
        self.assertEqual(demo.resolve_scenarios("eicar,phishing"), ("eicar", "phishing"))
        with self.assertRaises(ValueError):
            demo.resolve_scenarios("eicar,nonexistent")

    def test_dry_run_outputs_valid_json_without_network(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = demo.main(["--dry-run", "--scenarios", "eicar,unknown-exec"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertEqual(len(payload["agents"]), 2)
        self.assertEqual(len(payload["events"]), 2)
        self.assertEqual(len(payload["hitl_decisions"]), 1)

    def test_live_post_roundtrip_against_mock_servers(self):
        received: list[tuple[str, str, dict]] = []

        class MockHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                auth = self.headers.get("Authorization", "")
                received.append((self.path, auth, body))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, format, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), MockHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = demo.main(
                    [
                        "--fleet-url",
                        url,
                        "--alert-log-url",
                        url,
                        "--env-file",
                        "",
                        "--token",
                        "secret-fleet",
                        "--alert-log-token",
                        "secret-alert",
                    ]
                )
            self.assertEqual(rc, 0)
        finally:
            srv.shutdown()
            srv.server_close()

        paths = [p for p, _, _ in received]
        self.assertEqual(paths.count("/api/heartbeat"), 2)
        self.assertEqual(paths.count("/webhook-log"), 5)
        self.assertEqual(paths.count("/api/ingest/suricata"), 1)
        self.assertEqual(paths.count("/decision/pending"), 2)
        fleet_auths = {a for p, a, _ in received if p in ("/api/heartbeat", "/webhook-log", "/api/ingest/suricata")}
        alert_auths = {a for p, a, _ in received if p == "/decision/pending"}
        self.assertEqual(fleet_auths, {"Bearer secret-fleet"})
        self.assertEqual(alert_auths, {"Bearer secret-alert"})


if __name__ == "__main__":
    unittest.main()
