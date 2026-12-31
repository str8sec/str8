import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

os.environ.setdefault(
    "FLEET_STATE_FILE",
    os.path.join(tempfile.mkdtemp(prefix="fleet-prom-state-"), "fleet-state.json"),
)
os.environ.setdefault(
    "FLEET_EVENTS_DB",
    os.path.join(tempfile.mkdtemp(prefix="fleet-prom-events-"), "events.db"),
)
os.environ["FLEET_COMMAND_TOKEN"] = "command-" + "p" * 48
os.environ["FLEET_AGENT_POLL_TOKENS_JSON"] = json.dumps({"009": "poll-" + "q" * 48})

FM_SPEC = importlib.util.spec_from_file_location(
    "fleet_monitor_prom_test", Path(__file__).with_name("fleet-monitor.py")
)
assert FM_SPEC and FM_SPEC.loader
fm = importlib.util.module_from_spec(FM_SPEC)
FM_SPEC.loader.exec_module(fm)
fm._event_store_init()

AL_DIR = tempfile.mkdtemp(prefix="alert-log-prom-")
os.environ["ALERT_LOG_FILE"] = os.path.join(AL_DIR, "alerts.jsonl")
os.environ["ALERT_LOG_TOKEN"] = "alert-log-prom-token-1234567890abcdef"

AL_SPEC = importlib.util.spec_from_file_location(
    "alert_log_prom_test", Path(__file__).with_name("alert-log.py")
)
assert AL_SPEC and AL_SPEC.loader
al = importlib.util.module_from_spec(AL_SPEC)
AL_SPEC.loader.exec_module(al)


class PrometheusMetricsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fm_srv = HTTPServer(("127.0.0.1", 0), fm.Handler)
        cls.fm_port = cls.fm_srv.server_address[1]
        threading.Thread(target=cls.fm_srv.serve_forever, daemon=True).start()

        cls.al_srv = HTTPServer(("127.0.0.1", 0), al.Handler)
        cls.al_port = cls.al_srv.server_address[1]
        threading.Thread(target=cls.al_srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.fm_srv.shutdown()
        cls.fm_srv.server_close()
        cls.al_srv.shutdown()
        cls.al_srv.server_close()

    def _get(self, port, path, headers=None):
        req = Request(f"http://127.0.0.1:{port}{path}", headers=headers or {}, method="GET")
        try:
            with urlopen(req, timeout=5) as r:
                return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8")
        except HTTPError as he:
            return he.code, he.headers.get("Content-Type", ""), he.read().decode("utf-8")

    def test_fleet_monitor_metrics_requires_auth_and_exposes_gauges(self):
        os.environ.pop("FLEET_METRICS_PUBLIC", None)
        unauth_code, _, _ = self._get(self.fm_port, "/metrics")
        self.assertEqual(unauth_code, 401)

        fm.HEARTBEATS["009"] = {
            "name": "agent-prom",
            "ip": "10.0.0.9",
            "version": "0.4.0",
            "last_seen": time.time(),
            "first_seen": time.time(),
        }
        code, ctype, body = self._get(
            self.fm_port,
            "/metrics",
            headers={"Authorization": f"Bearer {fm.FLEET_COMMAND_TOKEN}"},
        )
        self.assertEqual(code, 200)
        self.assertIn("text/plain", ctype)
        self.assertIn("str8_fleet_uptime_seconds", body)
        self.assertIn('str8_fleet_agents{type="rust",status="active"} 1', body)
        self.assertIn("str8_fleet_vt_cache_entries", body)
        self.assertIn("str8_fleet_ai_circuit_breaker_open 0", body)

        # Opt-in loopback public scrape mode
        os.environ["FLEET_METRICS_PUBLIC"] = "1"
        try:
            pub_code, _, pub_body = self._get(self.fm_port, "/metrics")
            self.assertEqual(pub_code, 200)
            self.assertIn("str8_fleet_events_stored_total", pub_body)
        finally:
            os.environ.pop("FLEET_METRICS_PUBLIC", None)

    def test_alert_log_metrics_exposes_hitl_and_record_counters(self):
        unauth_code, _, _ = self._get(self.al_port, "/metrics")
        self.assertEqual(unauth_code, 401)

        al.append_records([{"ts": "2026-12-31T00:00:00Z", "severity": "HIGH", "workflow": "malware"}])
        rec, err = al.register_pending(
            {
                "hash": "c" * 64,
                "agent_id": "009",
                "filepath": "/home/alice/Downloads/sample.bin",
                "severity": "HIGH",
                "hitl": True,
            }
        )
        self.assertIsNone(err)
        self.assertEqual(rec["status"], "pending")

        code, ctype, body = self._get(
            self.al_port,
            "/metrics",
            headers={"Authorization": f"Bearer {al.LOG_TOKEN}"},
        )
        self.assertEqual(code, 200)
        self.assertIn("text/plain", ctype)
        self.assertIn("str8_alert_log_records_total 1", body)
        self.assertIn('str8_alert_log_records_by_severity{severity="HIGH"} 1', body)
        self.assertIn('str8_hitl_decisions_total{status="pending"} 1', body)


if __name__ == "__main__":
    unittest.main()
