#!/usr/bin/env python3
"""Unit tests for Workstream 6 (SOC Operational Completeness v1.1):
- Persistent Command Queue & Execution History (ACK)
- Centralized Tamper-Evident Audit Trail (SHA-256 hash chain)
- Agent Lifecycle Management (Revoke & Poll Token Rotation)
- Alert Triage Lifecycle & Event Enrichment
- Dashboard HITL Approval Queue Integration
"""
import importlib.util
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

TEST_COMMAND_TOKEN = "cmd-" + "c" * 48
TEST_POLL_TOKEN_009 = "poll-009-" + "p" * 44
TEST_ALERT_LOG_TOKEN = "al-" + "a" * 50

os.environ.setdefault("FLEET_COMMAND_TOKEN", TEST_COMMAND_TOKEN)
os.environ.setdefault(
    "FLEET_AGENT_POLL_TOKENS_JSON",
    json.dumps({"009": TEST_POLL_TOKEN_009}),
)
os.environ.setdefault("ALERT_LOG_TOKEN", TEST_ALERT_LOG_TOKEN)

SCRIPT_PATH = Path(__file__).resolve().with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor_soc_test", SCRIPT_PATH)
fleet_monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fleet_monitor)


class SocOpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls._tmpdir.name, "test-soc-events.db")
        cls.state_path = os.path.join(cls._tmpdir.name, "test-soc-state.json")
        fleet_monitor.EVENTS_DB = cls.db_path
        fleet_monitor.STATE_FILE = cls.state_path
        fleet_monitor.FLEET_COMMAND_TOKEN = TEST_COMMAND_TOKEN
        fleet_monitor.FLEET_AGENT_POLL_TOKENS = {"009": TEST_POLL_TOKEN_009}
        fleet_monitor._event_store_init()

        cls.server = HTTPServer(("127.0.0.1", 0), fleet_monitor.Handler)
        cls.port = cls.server.server_port
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        cls._tmpdir.cleanup()

    def setUp(self):
        fleet_monitor.FLEET_COMMAND_TOKEN = TEST_COMMAND_TOKEN
        fleet_monitor.FLEET_AGENT_POLL_TOKENS = {"009": TEST_POLL_TOKEN_009}
        fleet_monitor.COMMANDS.clear()
        fleet_monitor.EVENTS.clear()
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute("DELETE FROM commands")
            conn.execute("DELETE FROM audit_logs")
            conn.execute("DELETE FROM alert_triage")
            conn.execute("DELETE FROM enrolled_agents")

    def request(self, method, path, body=None, token=None):
        headers = {}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=3) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            raw = err.read().decode("utf-8")
            err.close()
            return err.code, json.loads(raw)

    def test_persistent_command_lifecycle_and_restart_reload(self):
        # 1. Queue command
        code, body = self.request(
            "POST",
            "/api/commands",
            {
                "agent_id": "009",
                "action": "quarantine",
                "target": "/home/ravi/Downloads/malware.bin",
                "by": "analyst@soar.local",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(body["status"], "queued")

        # 2. Simulate fleet-monitor restart: clear in-memory dict, reload from SQLite
        fleet_monitor.COMMANDS.clear()
        fleet_monitor._command_store_load_queued()
        self.assertEqual(len(fleet_monitor.COMMANDS.get("009", [])), 1)
        cmd_id = fleet_monitor.COMMANDS["009"][0]["id"]
        self.assertTrue(cmd_id.startswith("cmd_"))

        # 3. Verify command history shows status='queued'
        code, hist = self.request(
            "GET", "/api/commands/history?agent_id=009", token=TEST_COMMAND_TOKEN
        )
        self.assertEqual(code, 200)
        self.assertEqual(hist["counts"]["queued"], 1)
        self.assertEqual(hist["commands"][0]["id"], cmd_id)
        self.assertEqual(hist["commands"][0]["status"], "queued")

        # 4. Agent polls GET /api/commands -> transitions to 'delivered'
        code, poll_body = self.request(
            "GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(poll_body["commands"]), 1)
        self.assertEqual(poll_body["commands"][0]["id"], cmd_id)

        code, hist2 = self.request(
            "GET", "/api/commands/history?agent_id=009", token=TEST_COMMAND_TOKEN
        )
        self.assertEqual(hist2["counts"]["delivered"], 1)
        self.assertEqual(hist2["commands"][0]["status"], "delivered")

        # 5. Agent posts ACK -> transitions to 'succeeded'
        code, ack_body = self.request(
            "POST",
            "/api/commands/ack",
            {
                "id": cmd_id,
                "agent_id": "009",
                "status": "succeeded",
                "output": "quarantined to /var/lib/soar-agent/quarantine/123_malware.bin",
            },
            token=TEST_POLL_TOKEN_009,
        )
        self.assertEqual(code, 200)
        self.assertTrue(ack_body["ok"])
        self.assertEqual(ack_body["command"]["status"], "succeeded")
        self.assertIn("quarantined", ack_body["command"]["output"])

        code, hist3 = self.request(
            "GET", "/api/commands/history?agent_id=009", token=TEST_COMMAND_TOKEN
        )
        self.assertEqual(hist3["counts"]["succeeded"], 1)

    def test_audit_trail_hash_chain_verification_and_tamper_detection(self):
        # Generate several audited actions
        self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "scan", "target": "/home/ravi/Downloads"},
            token=TEST_COMMAND_TOKEN,
        )
        self.request(
            "POST",
            "/api/triage",
            {"event_key": "evt_101", "status": "investigating", "note": "Checking sample"},
            token=TEST_COMMAND_TOKEN,
        )

        code, audit = self.request("GET", "/api/audit?verify=1", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        self.assertTrue(audit["chain_valid"])
        self.assertGreaterEqual(audit["verified_count"], 2)
        self.assertIsNone(audit["broken_at_id"])

        # Tamper with an audit log entry in SQLite and verify chain_valid becomes False
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute("UPDATE audit_logs SET actor = 'attacker' WHERE id = (SELECT MIN(id) FROM audit_logs)")

        code, tampered = self.request("GET", "/api/audit?verify=1", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        self.assertFalse(tampered["chain_valid"])
        self.assertIsNotNone(tampered["broken_at_id"])

    def test_agent_rotate_and_revoke_lifecycle(self):
        # 1. Rotate token for agent 009
        code, rot = self.request(
            "POST",
            "/api/enroll/rotate",
            {"agent_id": "009", "rotated_by": "admin@soar.local"},
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertTrue(rot["success"])
        new_token = rot["result"]["poll_token"]
        self.assertGreaterEqual(len(new_token), 32)
        self.assertNotEqual(new_token, TEST_POLL_TOKEN_009)

        # Old token must be rejected (401), new token must succeed (200)
        code_old, _ = self.request("GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009)
        self.assertEqual(code_old, 401)
        code_new, _ = self.request("GET", "/api/commands?agent_id=009", token=new_token)
        self.assertEqual(code_new, 200)

        # 2. Queue a command then revoke agent 009
        self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "scan", "target": "/home/ravi/Downloads"},
            token=TEST_COMMAND_TOKEN,
        )
        code_rev, rev = self.request(
            "POST",
            "/api/enroll/revoke",
            {"agent_id": "009", "reason": "Host decommissioned", "revoked_by": "admin@soar.local"},
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code_rev, 200)
        self.assertTrue(rev["success"])
        self.assertEqual(rev["result"]["status"], "revoked")

        # Polling with rotated token must now return 403 (agent not registered)
        code_after, _ = self.request("GET", "/api/commands?agent_id=009", token=new_token)
        self.assertEqual(code_after, 403)

        # Agent revoked (even if still in HEARTBEATS) must not appear in active fleet roster
        fleet_monitor.HEARTBEATS["009"] = {
            "name": "revoked-host",
            "ip": "10.0.0.9",
            "os": "linux",
            "version": "0.3.0",
            "last_seen": 0,
            "revoked": True,
        }
        snap_after_rev = fleet_monitor.build_fleet(fleet_monitor._cfg())
        self.assertFalse(any(a["id"] == "009" for a in snap_after_rev["agents"]))

    def test_alert_triage_and_event_enrichment(self):
        # Insert an event via /webhook-log
        ev_hash = "e" * 64
        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "ravi-debian",
                "agent_id": "009",
                "path": "/home/ravi/Downloads/dropper.elf",
                "hash": ev_hash,
                "severity": "HIGH",
            },
            token=TEST_COMMAND_TOKEN,
        )

        code, ev_resp = self.request("GET", "/api/events", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        ev_id = ev_resp["events"][0]["id"]
        self.assertEqual(ev_resp["events"][0]["triage_status"], "new")

        # Update triage status
        code, tr_resp = self.request(
            "POST",
            "/api/triage",
            {
                "event_key": ev_id,
                "status": "contained",
                "assignee": "ravi@soar.local",
                "note": "Quarantined via Rust agent",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(tr_resp["updated"], 1)

        # Verify /api/events now includes enriched triage fields
        code, ev_after = self.request("GET", "/api/events", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        self.assertEqual(ev_after["events"][0]["triage_status"], "contained")
        self.assertEqual(ev_after["events"][0]["triage_assignee"], "ravi@soar.local")
        self.assertEqual(ev_after["events"][0]["triage_note"], "Quarantined via Rust agent")

    def test_dashboard_hitl_resolve_dispatches_rust_command_and_updates_triage(self):
        # Start a lightweight mock alert-log server
        class _MockAlertLogHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                resp = {
                    "ok": True,
                    "found": True,
                    "duplicate": False,
                    "did": body.get("did") or "did1234567890",
                    "hash": body.get("hash") or ("f" * 64),
                    "agent_id": "009",
                    "filepath": "/home/ravi/Downloads/ransom.bin",
                    "severity": "HIGH",
                    "action": body.get("action", "quarantine"),
                    "by": body.get("by", "analyst"),
                    "response_secs": 12,
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        mock_srv = HTTPServer(("127.0.0.1", 0), _MockAlertLogHandler)
        mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thread.start()
        old_url = os.environ.get("ALERT_LOG_URL")
        os.environ["ALERT_LOG_URL"] = f"http://127.0.0.1:{mock_srv.server_port}"
        try:
            code, res = self.request(
                "POST",
                "/api/hitl/resolve",
                {
                    "did": "did1234567890",
                    "hash": "f" * 64,
                    "agent_id": "009",
                    "action": "quarantine",
                    "by": "ravi@soar.local",
                    "note": "Approved from dashboard",
                },
                token=TEST_COMMAND_TOKEN,
            )
            self.assertEqual(code, 200)
            self.assertTrue(res["ok"])
            self.assertIsNotNone(res["ar_dispatched"])
            self.assertEqual(res["ar_dispatched"]["action"], "quarantine")
            self.assertEqual(res["ar_dispatched"]["target"], "/home/ravi/Downloads/ransom.bin")

            # Verify command is queued for agent 009
            self.assertEqual(len(fleet_monitor.COMMANDS.get("009", [])), 1)
            self.assertEqual(fleet_monitor.COMMANDS["009"][0]["action"], "quarantine")
        finally:
            if old_url is None:
                os.environ.pop("ALERT_LOG_URL", None)
            else:
                os.environ["ALERT_LOG_URL"] = old_url
            mock_srv.shutdown()
            mock_srv.server_close()

    def test_hitl_resolve_sinkhole_extracts_domain_and_queues_command(self):
        class _MockPhishAlertLogHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                resp = {
                    "ok": True,
                    "found": True,
                    "duplicate": False,
                    "did": body.get("did") or "phishdid1234",
                    "hash": body.get("hash") or "phish:0123456789abcdef",
                    "agent_id": "009",
                    "filepath": "https://evil-login.example.test/auth?u=1",
                    "severity": "MEDIUM",
                    "action": body.get("action", "sinkhole"),
                    "by": body.get("by", "analyst"),
                    "response_secs": 8,
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        mock_srv = HTTPServer(("127.0.0.1", 0), _MockPhishAlertLogHandler)
        mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thread.start()
        old_url = os.environ.get("ALERT_LOG_URL")
        os.environ["ALERT_LOG_URL"] = f"http://127.0.0.1:{mock_srv.server_port}"
        try:
            code, res = self.request(
                "POST",
                "/api/hitl/resolve",
                {
                    "did": "phishdid1234",
                    "hash": "phish:0123456789abcdef",
                    "agent_id": "009",
                    "action": "sinkhole",
                    "by": "ravi@soar.local",
                    "note": "Block phishing domain",
                },
                token=TEST_COMMAND_TOKEN,
            )
            self.assertEqual(code, 200)
            self.assertTrue(res["ok"])
            self.assertIsNotNone(res["ar_dispatched"])
            self.assertEqual(res["ar_dispatched"]["action"], "sinkhole")
            self.assertEqual(res["ar_dispatched"]["target"], "evil-login.example.test")
            self.assertEqual(len(fleet_monitor.COMMANDS.get("009", [])), 1)
            self.assertEqual(fleet_monitor.COMMANDS["009"][0]["action"], "sinkhole")
            self.assertEqual(fleet_monitor.COMMANDS["009"][0]["target"], "evil-login.example.test")
        finally:
            if old_url is None:
                os.environ.pop("ALERT_LOG_URL", None)
            else:
                os.environ["ALERT_LOG_URL"] = old_url
            mock_srv.shutdown()
            mock_srv.server_close()

    def test_agent_risk_level_classification(self):
        # Agent 009: CRITICAL alert -> level 'high'
        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "host-crit",
                "agent_id": "009",
                "path": "/tmp/crit.elf",
                "hash": "1" * 64,
                "severity": "CRITICAL",
            },
            token=TEST_COMMAND_TOKEN,
        )
        # Agent 010: 1 HIGH alert -> level 'medium'
        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "host-med",
                "agent_id": "010",
                "path": "/tmp/med.sh",
                "hash": "2" * 64,
                "severity": "HIGH",
            },
            token=TEST_COMMAND_TOKEN,
        )
        # Agent 011: INFO + false_positive HIGH -> tidak boleh masuk tinggi/sedang
        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "host-low",
                "agent_id": "011",
                "path": "/tmp/info.txt",
                "hash": "3" * 64,
                "severity": "INFO",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "host-low",
                "agent_id": "011",
                "path": "/tmp/fp.exe",
                "hash": "4" * 64,
                "severity": "HIGH",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.request(
            "POST",
            "/api/triage",
            {"event_key": f"011:{'4' * 64}", "status": "false_positive"},
            token=TEST_COMMAND_TOKEN,
        )

        risk_map = fleet_monitor._fleet_soc.compute_agent_risk_map(fleet_monitor._db, window_days=7)
        self.assertEqual(risk_map["009"]["level"], "high")
        self.assertEqual(risk_map["009"]["critical"], 1)
        self.assertEqual(risk_map["010"]["level"], "medium")
        self.assertEqual(risk_map["010"]["high"], 1)
        self.assertNotIn("011", risk_map)

        # Pastikan build_fleet() menyertakan field risk per agent + risk_summary
        fleet_monitor.HEARTBEATS["009"] = {
            "name": "host-crit",
            "ip": "10.0.0.9",
            "os": "linux",
            "version": "0.3.0",
            "last_seen": 9999999999.0,
        }
        snap = fleet_monitor.build_fleet(fleet_monitor._cfg())
        a009 = next(a for a in snap["agents"] if a["id"] == "009")
        self.assertEqual(a009["risk"]["level"], "high")
        self.assertGreaterEqual(snap["stats"]["risk_summary"]["high"], 1)

    def test_stale_delivered_commands_expire_after_ack_timeout(self):
        old_epoch = 1700000000.0
        fleet_monitor._fleet_soc.persist_queued_command(
            fleet_monitor._db,
            {"id": "cmd_stale_dlv", "agent_id": "009", "action": "quarantine", "target": "/tmp/a.exe"},
            now_epoch=old_epoch,
            now_iso="2026-11-21T09:18:09+08:00",
        )
        fleet_monitor._fleet_soc.mark_commands_delivered(
            fleet_monitor._db,
            "009",
            [{"id": "cmd_stale_dlv"}],
            now_epoch=old_epoch + 5,
            now_iso="2026-11-21T09:18:14+08:00",
        )
        # Belum melewati COMMAND_DELIVERED_ACK_TTL -> masih delivered
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.row_factory = sqlite3.Row
            fleet_monitor._fleet_soc.expire_stale_commands_conn(
                conn, now_epoch=old_epoch + 60, now_iso="2026-11-21T09:19:09+08:00"
            )
            row = conn.execute("SELECT status FROM commands WHERE id = 'cmd_stale_dlv'").fetchone()
            self.assertEqual(row["status"], "delivered")

            # Lewat COMMAND_DELIVERED_ACK_TTL -> otomatis expired dengan keterangan ACK timeout
            fleet_monitor._fleet_soc.expire_stale_commands_conn(
                conn,
                now_epoch=old_epoch + fleet_monitor._fleet_soc.COMMAND_DELIVERED_ACK_TTL + 10,
                now_iso="2026-11-21T09:33:19+08:00",
            )
            row2 = conn.execute("SELECT status, output FROM commands WHERE id = 'cmd_stale_dlv'").fetchone()
            self.assertEqual(row2["status"], "expired")
            self.assertIn("ACK", row2["output"])

    def test_auto_triage_server_filter_and_quarantine_vault(self):
        # 1. Playbook webhook with status=quarantined auto-marks triage=contained
        code, wh = self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "nixbox",
                "agent_id": "009",
                "path": "/tmp/vault_mal.exe",
                "hash": "a" * 64,
                "severity": "CRITICAL",
                "status": "quarantined",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        ev_id = wh["id"]

        # Non-quarantined event remains triage=new
        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "nixbox",
                "agent_id": "009",
                "path": "/tmp/other_alert.exe",
                "hash": "b" * 64,
                "severity": "HIGH",
                "status": "alerted",
            },
            token=TEST_COMMAND_TOKEN,
        )

        # 2. Server-side /api/events/history?triage=contained returns only contained events with exact total
        code, h_cont = self.request("GET", "/api/events/history?triage=contained", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        self.assertEqual(h_cont["total"], 1)
        self.assertEqual(h_cont["events"][0]["id"], ev_id)
        self.assertEqual(h_cont["events"][0]["triage_status"], "contained")

        # 3. Manual analyst triage must NOT be overwritten by auto_sync_triage_if_unset
        _ignored_code, fp_ev = self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "nixbox",
                "agent_id": "009",
                "path": "/tmp/manual_fp.exe",
                "hash": "c" * 64,
                "severity": "HIGH",
                "status": "alerted",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.request(
            "POST",
            "/api/triage",
            {"event_key": fp_ev["id"], "status": "false_positive"},
            token=TEST_COMMAND_TOKEN,
        )
        fleet_monitor._fleet_soc.auto_sync_triage_if_unset(fleet_monitor._db, [fp_ev["id"]], "contained")
        _, h_fp = self.request("GET", "/api/events/history?triage=false_positive", token=TEST_COMMAND_TOKEN)
        self.assertEqual(h_fp["total"], 1)
        self.assertEqual(h_fp["events"][0]["id"], fp_ev["id"])

        # 4. Quarantine command ACK succeeded -> appears in /api/quarantine + action filter works
        _, q_cmd = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "quarantine", "target": "/tmp/vault_mal.exe"},
            token=TEST_COMMAND_TOKEN,
        )
        _ = q_cmd
        _, poll_res = self.request("GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009)
        q_id = poll_res["commands"][0]["id"]
        self.request(
            "POST",
            "/api/commands/ack",
            {"id": q_id, "agent_id": "009", "status": "succeeded", "output": "moved to quarantine"},
            token=TEST_POLL_TOKEN_009,
        )
        code, vault1 = self.request("GET", "/api/quarantine", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        self.assertEqual(vault1["total"], 1)
        self.assertEqual(vault1["files"][0]["target"], "/tmp/vault_mal.exe")

        code, cmd_q = self.request("GET", "/api/commands/history?action=quarantine", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        self.assertTrue(all(c["action"] == "quarantine" for c in cmd_q["commands"]))

        # 5. Restore command ACK succeeded -> leaves /api/quarantine and promotes contained -> resolved
        self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "restore", "target": "/tmp/vault_mal.exe"},
            token=TEST_COMMAND_TOKEN,
        )
        _, poll_res2 = self.request("GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009)
        r_id = poll_res2["commands"][0]["id"]
        self.request(
            "POST",
            "/api/commands/ack",
            {"id": r_id, "agent_id": "009", "status": "succeeded", "output": "restored"},
            token=TEST_POLL_TOKEN_009,
        )
        _, vault2 = self.request("GET", "/api/quarantine", token=TEST_COMMAND_TOKEN)
        self.assertEqual(vault2["total"], 0)
        _, h_res = self.request("GET", "/api/events/history?triage=resolved", token=TEST_COMMAND_TOKEN)
        self.assertEqual(h_res["total"], 1)
        self.assertEqual(h_res["events"][0]["id"], ev_id)

    def test_contained_label_does_not_leak_to_other_copies_of_same_file(self):
        def log(path, status):
            _, ev = self.request(
                "POST",
                "/webhook-log",
                {"agent": "nixbox", "agent_id": "009", "path": path, "hash": "d" * 64,
                 "severity": "MEDIUM", "status": status},
                token=TEST_COMMAND_TOKEN,
            )
            return ev["id"]

        def triage():
            _, res = self.request("GET", "/api/events", token=TEST_COMMAND_TOKEN)
            return {e["id"]: e["triage_status"] for e in res["events"]}

        def run_command(action, path):
            self.request(
                "POST", "/api/commands", {"agent_id": "009", "action": action, "target": path},
                token=TEST_COMMAND_TOKEN,
            )
            _, polled = self.request("GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009)
            self.request(
                "POST", "/api/commands/ack",
                {"id": polled["commands"][0]["id"], "agent_id": "009", "status": "succeeded"},
                token=TEST_POLL_TOKEN_009,
            )

        # Raw file event and its playbook event describe the same file: both contained
        raw = log("/tmp/a.exe", "observed")
        locked = log("/tmp/a.exe", "quarantined")
        run_command("quarantine", "/tmp/a.exe")
        copy = log("/tmp/b.exe", "pending-hitl")
        self.assertEqual(triage(), {raw: "contained", locked: "contained", copy: "new"})

        # Analyst approves one pending copy: the other copy stays open
        other = log("/tmp/c.exe", "pending-hitl")
        fleet_monitor._fleet_soc.sync_decision_triage(
            fleet_monitor._db, agent_id="009", event_hash="d" * 64, target="/tmp/b.exe",
            triage_status="contained", updated_by="ravi", force_upsert=True,
        )
        self.assertEqual(triage()[copy], "contained")
        self.assertEqual(triage()[other], "new")

        # Fingerprint rows written by older versions are ignored
        fleet_monitor._fleet_soc.upsert_triage(fleet_monitor._db, "009:" + "d" * 64, "contained")
        self.assertEqual(triage()[other], "new")

        # A false-positive verdict is about the content, so it still covers every open copy
        fleet_monitor._fleet_soc.sync_decision_triage(
            fleet_monitor._db, agent_id="009", event_hash="d" * 64,
            triage_status="false_positive", updated_by="ravi", force_upsert=True,
        )
        self.assertEqual(triage()[other], "false_positive")

        run_command("restore", "/tmp/a.exe")
        self.assertEqual(triage()[locked], "resolved")
        self.assertEqual(triage()[copy], "contained")

        # Locking a new file at the same path does not reopen closed alerts
        redrop = log("/tmp/a.exe", "pending-hitl")
        fleet_monitor._fleet_soc.sync_decision_triage(
            fleet_monitor._db, agent_id="009", event_hash="d" * 64, target="/tmp/a.exe",
            triage_status="contained", updated_by="ravi", force_upsert=True,
        )
        self.assertEqual(triage()[redrop], "contained")
        self.assertEqual(triage()[locked], "resolved")

    def test_heartbeat_manifest_sync_and_restore_cleanup(self):
        # 1. Heartbeat melaporkan quarantined_files dari manifest.json agent (mis. sebelum era ACK)
        code, hb = self.request(
            "POST",
            "/api/heartbeat",
            {
                "id": "009",
                "name": "nixbox",
                "version": "0.4.0",
                "os": "linux",
                "quarantined_files": [
                    {
                        "original": "/home/ravi/Downloads/legacy_malware.exe",
                        "quarantined": "/home/ravi/.soar-quarantine/legacy_malware.exe.1795358692.quarantined",
                        "timestamp": 1795358692,
                    }
                ],
            },
            token=TEST_POLL_TOKEN_009,
        )
        self.assertEqual(code, 200)
        self.assertEqual(hb["status"], "ok")

        # Muncul di /api/quarantine walau tak ada baris commands sebelumnya
        code, vault = self.request("GET", "/api/quarantine?agent_id=009", token=TEST_COMMAND_TOKEN)
        self.assertEqual(code, 200)
        self.assertEqual(vault["total"], 1)
        self.assertEqual(vault["files"][0]["command_id"], "manifest")
        self.assertEqual(vault["files"][0]["target"], "/home/ravi/Downloads/legacy_malware.exe")

        # 2. Restore ACK sukses langsung membersihkan entri manifest di DB
        self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "restore", "target": "/home/ravi/Downloads/legacy_malware.exe"},
            token=TEST_COMMAND_TOKEN,
        )
        _, poll_res = self.request("GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009)
        r_id = poll_res["commands"][0]["id"]
        self.request(
            "POST",
            "/api/commands/ack",
            {"id": r_id, "agent_id": "009", "status": "succeeded", "output": "restored"},
            token=TEST_POLL_TOKEN_009,
        )
        _, vault_after = self.request("GET", "/api/quarantine?agent_id=009", token=TEST_COMMAND_TOKEN)
        self.assertEqual(vault_after["total"], 0)

    def test_10_restore_by_quarantined_path_clears_quarantine_list(self):
        orig = "/home/ravi/Downloads/qpath_restore.exe"
        qpath = "/var/ossec/quarantine/qpath_restore.exe.1234.quar"
        self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "quarantine", "target": orig},
            token=TEST_COMMAND_TOKEN,
        )
        _, poll_q = self.request("GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009)
        q_id = poll_q["commands"][0]["id"]
        self.request(
            "POST",
            "/api/commands/ack",
            {"id": q_id, "agent_id": "009", "status": "succeeded", "output": f"quarantined {orig} to {qpath}"},
            token=TEST_POLL_TOKEN_009,
        )
        _, vault_mid = self.request("GET", "/api/quarantine?agent_id=009", token=TEST_COMMAND_TOKEN)
        self.assertEqual(vault_mid["total"], 1)

        self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "restore", "target": qpath},
            token=TEST_COMMAND_TOKEN,
        )
        _, poll_r = self.request("GET", "/api/commands?agent_id=009", token=TEST_POLL_TOKEN_009)
        r_id = poll_r["commands"][0]["id"]
        self.request(
            "POST",
            "/api/commands/ack",
            {"id": r_id, "agent_id": "009", "status": "succeeded", "output": f"restored {qpath} to {orig}"},
            token=TEST_POLL_TOKEN_009,
        )
        _, vault_done = self.request("GET", "/api/quarantine?agent_id=009", token=TEST_COMMAND_TOKEN)
        self.assertEqual(vault_done["total"], 0)

    def test_11_webhook_analyst_fp_syncs_chain_events_and_preserves_future(self):
        created_ids = []
        try:
            # 1. Event process_chain awal masuk dengan hash kosong + pending-hitl
            _, ev1 = self.request(
                "POST",
                "/webhook-log",
                {
                    "agent": "BALI-HANDMADE",
                    "agent_id": "016",
                    "ts": "2026-12-16T07:30:43Z",
                    "path": r"C:\Windows\System32\cscript.exe",
                    "hash": "",
                    "rule_id": "110008",
                    "severity": "MEDIUM",
                    "status": "pending-hitl",
                },
                token=TEST_COMMAND_TOKEN,
            )
            ev1_id = ev1["id"]
            created_ids.append(ev1_id)

            # Pastikan sebelum FP agent 016 masuk risk_map (medium)
            risk_before = fleet_monitor._fleet_soc.compute_agent_risk_map(fleet_monitor._db, window_days=3650)
            self.assertEqual(risk_before["016"]["level"], "medium")

            # 2. Analis klik False Positive di Telegram -> soar-flow kirim /webhook-log analyst-fp
            _, ev_fp = self.request(
                "POST",
                "/webhook-log",
                {
                    "agent": "BALI-HANDMADE",
                    "agent_id": "016",
                    "ts": "2026-12-16T07:50:54Z",
                    "path": r"C:\Windows\System32\cscript.exe",
                    "hash": "chain:110008:016",
                    "severity": "MEDIUM",
                    "status": "analyst-fp",
                    "action": "false_positive",
                    "by": "Ravi Arnan Irianto_FT",
                    "ai": "keputusan analis via Telegram (Ravi Arnan Irianto_FT)",
                },
                token=TEST_COMMAND_TOKEN,
            )
            fp_id = ev_fp["id"]
            created_ids.append(fp_id)

            # Event asli & event analyst-fp keduanya bertriage false_positive, rule_id terisi, dan 016 bersih dari risk_map
            _, hist = self.request("GET", "/api/events/history?agent_id=016&limit=10", token=TEST_COMMAND_TOKEN)
            by_id = {e["id"]: e for e in hist["events"]}
            self.assertEqual(by_id[ev1_id]["triage_status"], "false_positive")
            self.assertEqual(by_id[fp_id]["triage_status"], "false_positive")
            self.assertEqual(by_id[fp_id]["rule_id"], "110008")

            risk_after = fleet_monitor._fleet_soc.compute_agent_risk_map(fleet_monitor._db, window_days=3650)
            self.assertNotIn("016", risk_after)

            # 3. Event 110008 BARU di masa depan tidak boleh otomatis disembunyikan sebagai false_positive
            _, ev_future = self.request(
                "POST",
                "/webhook-log",
                {
                    "agent": "BALI-HANDMADE",
                    "agent_id": "016",
                    "ts": "2026-12-16T09:00:00Z",
                    "path": r"C:\Windows\System32\cmd.exe",
                    "hash": "",
                    "rule_id": "110008",
                    "severity": "MEDIUM",
                    "status": "pending-hitl",
                },
                token=TEST_COMMAND_TOKEN,
            )
            created_ids.append(ev_future["id"])
            _, hist2 = self.request("GET", "/api/events/history?agent_id=016&limit=10", token=TEST_COMMAND_TOKEN)
            by_id2 = {e["id"]: e for e in hist2["events"]}
            self.assertEqual(by_id2[ev_future["id"]]["triage_status"], "new")
        finally:
            if created_ids:
                with closing(sqlite3.connect(self.db_path)) as conn, conn:
                    placeholders = ",".join("?" * len(created_ids))
                    conn.execute(f"DELETE FROM events WHERE id IN ({placeholders})", created_ids)

    def test_12_webhook_analyst_ack_and_unpadded_agent_id_sync(self):
        created_ids = []
        try:
            # 1. Event process_chain dengan agent_id numerik tanpa zero-padding + detik tanpa mikrodetik
            _, ev1 = self.request(
                "POST",
                "/webhook-log",
                {
                    "agent": "KASIR-017",
                    "agent_id": "17",
                    "ts": "2026-12-16T08:00:43Z",
                    "path": r"C:\Windows\System32\powershell.exe",
                    "hash": "",
                    "rule_id": "110002",
                    "severity": "HIGH",
                    "status": "pending-hitl",
                },
                token=TEST_COMMAND_TOKEN,
            )
            created_ids.append(ev1["id"])

            # 2. Analis klik Acknowledge di Telegram dalam detik yang sama (dengan mikrodetik)
            _, ev_ack = self.request(
                "POST",
                "/webhook-log",
                {
                    "agent": "KASIR-017",
                    "agent_id": "17",
                    "ts": "2026-12-16T08:00:43.250000Z",
                    "path": r"C:\Windows\System32\powershell.exe",
                    "hash": "chain:110002:017",
                    "severity": "HIGH",
                    "status": "analyst-ack",
                    "action": "acknowledged",
                    "by": "Ravi",
                },
                token=TEST_COMMAND_TOKEN,
            )
            created_ids.append(ev_ack["id"])

            _, hist = self.request("GET", "/api/events/history?agent_id=017&limit=10", token=TEST_COMMAND_TOKEN)
            by_id = {e["id"]: e for e in hist["events"]}
            self.assertEqual(by_id[ev1["id"]]["agent_id"], "017")
            self.assertEqual(by_id[ev1["id"]]["triage_status"], "investigating")
            self.assertEqual(by_id[ev_ack["id"]]["triage_status"], "investigating")

            # 3. Pastikan kunci sintetis chain:110002:017 tidak disimpan di alert_triage
            with closing(sqlite3.connect(self.db_path)) as conn:
                synthetic = conn.execute(
                    "SELECT event_key FROM alert_triage WHERE event_key LIKE '%chain:110002:017%'"
                ).fetchall()
            self.assertEqual(synthetic, [])
        finally:
            if created_ids:
                with closing(sqlite3.connect(self.db_path)) as conn, conn:
                    placeholders = ",".join("?" * len(created_ids))
                    conn.execute(f"DELETE FROM events WHERE id IN ({placeholders})", created_ids)
                    conn.execute(
                        f"DELETE FROM alert_triage WHERE event_key IN ({placeholders})", created_ids
                    )

    def test_13_triage_note_clear_vs_preserve_and_assignee_handling(self):
        # 1. Buat triage awal dengan note dan assignee eksplisit
        code, r1 = self.request(
            "POST",
            "/api/triage",
            {
                "event_key": "evt_note_clear_1",
                "status": "investigating",
                "assignee": "alice@soar.local",
                "note": "Initial analyst note",
                "updated_by": "alice@soar.local",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(r1["items"][0]["note"], "Initial analyst note")
        self.assertEqual(r1["items"][0]["assignee"], "alice@soar.local")

        # 2. Update tanpa field note & assignee -> pertahankan nilai lama
        code, r2 = self.request(
            "POST",
            "/api/triage",
            {
                "event_key": "evt_note_clear_1",
                "status": "contained",
                "updated_by": "bob@soar.local",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(r2["items"][0]["note"], "Initial analyst note")
        self.assertEqual(r2["items"][0]["assignee"], "alice@soar.local")

        # 3. Update dengan note="" -> kosongkan note secara eksplisit
        code, r3 = self.request(
            "POST",
            "/api/triage",
            {
                "event_key": "evt_note_clear_1",
                "status": "resolved",
                "note": "",
                "updated_by": "alice@soar.local",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(r3["items"][0]["note"], "")

        # 4. Update dengan assignee="" eksplisit -> kosongkan assignee
        code, r4 = self.request(
            "POST",
            "/api/triage",
            {
                "event_key": "evt_note_clear_1",
                "status": "new",
                "assignee": "",
                "updated_by": "alice@soar.local",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(r4["items"][0]["assignee"], "")

        # 5. Triage baru tanpa assignee eksplisit -> simpan updated_by sebagai assignee default
        code, r5 = self.request(
            "POST",
            "/api/triage",
            {
                "event_key": "evt_auto_assignee_2",
                "status": "investigating",
                "note": "Checked from dashboard",
                "updated_by": "ravi@soar.local",
            },
            token=TEST_COMMAND_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(r5["items"][0]["assignee"], "ravi@soar.local")

    def test_14_audit_trail_db_error_returns_500_and_invalid_chain(self):
        orig_db = fleet_monitor._db

        def broken_db():
            raise sqlite3.OperationalError("simulated database corruption")

        fleet_monitor._db = broken_db
        try:
            code_v1, body_v1 = self.request("GET", "/api/audit?verify=1", token=TEST_COMMAND_TOKEN)
            self.assertEqual(code_v1, 500)
            self.assertFalse(body_v1["chain_valid"])
            self.assertIn("simulated database corruption", body_v1.get("error", ""))

            code_v0, body_v0 = self.request("GET", "/api/audit?verify=0", token=TEST_COMMAND_TOKEN)
            self.assertEqual(code_v0, 500)
            self.assertFalse(body_v0["chain_valid"])
            self.assertIn("simulated database corruption", body_v0.get("error", ""))
        finally:
            fleet_monitor._db = orig_db

    def test_15_auth_login_uses_actor_ip_for_rate_limit_and_audit(self):
        # Clear any prior rate limit state
        fleet_monitor._clear_login_failures("203.0.113.10:nonexistent_actor_ip_user")
        fleet_monitor._clear_login_failures("198.51.100.22:nonexistent_actor_ip_user")
        try:
            for _ in range(10):
                code, _ = self.request(
                    "POST",
                    "/api/auth/login",
                    {"username": "nonexistent_actor_ip_user", "password": "wrong", "actor_ip": "203.0.113.10"},
                    token=TEST_COMMAND_TOKEN,
                )
                self.assertEqual(code, 401)

            # Percobaan ke-11 dari actor_ip sama harus kena 429
            code_rl, _ = self.request(
                "POST",
                "/api/auth/login",
                {"username": "nonexistent_actor_ip_user", "password": "wrong", "actor_ip": "203.0.113.10"},
                token=TEST_COMMAND_TOKEN,
            )
            self.assertEqual(code_rl, 429)

            # Percobaan dari actor_ip berbeda untuk username sama TIDAK boleh ikut ter-rate-limit
            code_other_ip, _ = self.request(
                "POST",
                "/api/auth/login",
                {"username": "nonexistent_actor_ip_user", "password": "wrong", "actor_ip": "198.51.100.22"},
                token=TEST_COMMAND_TOKEN,
            )
            self.assertEqual(code_other_ip, 401)

            # Audit log mencatat actor_ip yang dikirim bukan 127.0.0.1
            code_aud, aud = self.request("GET", "/api/audit?action=auth.login.failed&limit=20", token=TEST_COMMAND_TOKEN)
            self.assertEqual(code_aud, 200)
            ips = {row["ip"] for row in aud["logs"]}
            self.assertIn("203.0.113.10", ips)
            self.assertIn("198.51.100.22", ips)
        finally:
            fleet_monitor._clear_login_failures("203.0.113.10:nonexistent_actor_ip_user")
            fleet_monitor._clear_login_failures("198.51.100.22:nonexistent_actor_ip_user")


if __name__ == "__main__":
    unittest.main()
