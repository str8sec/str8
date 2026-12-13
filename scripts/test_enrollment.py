#!/usr/bin/env python3
"""
Unit test untuk Automated Agent Enrollment & Approval Workflow (Tahap 2).
Memverifikasi:
- Pembuatan permohonan pendaftaran agent (pending request)
- Lookup status permohonan pendaftaran
- Persetujuan (Approve) oleh admin yang menerbitkan Agent ID dan Poll Token unik
- Pendaftaran token ke dalam FLEET_AGENT_POLL_TOKENS secara dinamis
- Penolakan (Reject) permohonan pendaftaran
- Pemuatan ulang enrolled agents dari database SQLite
- Pembuatan script bash dan powershell installer otomatis
"""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

_TEST_DIR = tempfile.TemporaryDirectory()
os.environ["FLEET_EVENTS_DB"] = os.path.join(_TEST_DIR.name, "test-enrollment.db")
os.environ["FLEET_COMMAND_TOKEN"] = "test-command-token-enroll-12345678"

MODULE_PATH = Path(__file__).with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor", MODULE_PATH)
assert SPEC and SPEC.loader
fm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fm)


class TestAgentEnrollment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fm._event_store_init()

    def test_01_create_enrollment_request(self):
        req = fm._enroll_request_create(
            hostname="finance-workstation-01",
            os_name="linux",
            arch="x86_64",
            ip="192.168.1.105",
        )
        self.assertIsNotNone(req)
        self.assertTrue(req["request_id"].startswith("req_"))
        self.assertEqual(req["hostname"], "finance-workstation-01")
        self.assertEqual(req["status"], "pending")
        self.assertEqual(req["os"], "linux")

        # Verifikasi via lookup
        fetched = fm._enroll_request_get(req["request_id"])
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["id"], req["request_id"])
        self.assertEqual(fetched["status"], "pending")
        self.assertIsNone(fetched["agent_id"])

    def test_02_list_enrollment_requests(self):
        reqs = fm._enroll_requests_list(status_filter="pending")
        self.assertGreaterEqual(len(reqs), 1)
        found = any(r["hostname"] == "finance-workstation-01" for r in reqs)
        self.assertTrue(found)

    def test_03_approve_enrollment_request(self):
        req = fm._enroll_request_create(
            hostname="hr-laptop-02",
            os_name="windows",
            arch="x64",
            ip="192.168.1.110",
        )
        approved = fm._enroll_request_approve(
            req_id=req["request_id"],
            custom_agent_id="004",
            custom_name="laptop-hr",
            approved_by="admin_test",
        )
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["agent_id"], "004")
        self.assertEqual(approved["agent_name"], "laptop-hr")
        self.assertGreaterEqual(len(approved["poll_token"]), 32)

        # Verifikasi bahwa token terdaftar di runtime memori FLEET_AGENT_POLL_TOKENS
        self.assertIn("004", fm.FLEET_AGENT_POLL_TOKENS)
        self.assertEqual(fm.FLEET_AGENT_POLL_TOKENS["004"], approved["poll_token"])

        # Verifikasi status lookup request
        status_info = fm._enroll_request_get(req["request_id"])
        self.assertEqual(status_info["status"], "approved")
        self.assertEqual(status_info["agent_id"], "004")
        self.assertEqual(status_info["poll_token"], approved["poll_token"])

    def test_04_reject_enrollment_request(self):
        req = fm._enroll_request_create(
            hostname="unknown-rogue-device",
            os_name="linux",
            arch="arm64",
            ip="10.0.0.99",
        )
        rejected = fm._enroll_request_reject(req["request_id"], rejected_by="admin_test")
        self.assertEqual(rejected["status"], "rejected")

        # Status check
        status_info = fm._enroll_request_get(req["request_id"])
        self.assertEqual(status_info["status"], "rejected")
        self.assertIsNone(status_info["agent_id"])

    def test_05_cannot_reapprove_or_rereject(self):
        req = fm._enroll_request_create(hostname="test-once", os_name="linux")
        fm._enroll_request_approve(req["request_id"])
        with self.assertRaises(ValueError):
            fm._enroll_request_approve(req["request_id"])
        with self.assertRaises(ValueError):
            fm._enroll_request_reject(req["request_id"])

    def test_06_script_generation(self):
        origin = "https://soar.raviarnan.dev"
        sh_script = fm._generate_linux_installer_script(origin)
        self.assertIn(origin, sh_script)
        self.assertIn("/api/enroll/request", sh_script)
        self.assertIn("/api/enroll/status", sh_script)
        self.assertIn("soar-agent.service", sh_script)

        ps_script = fm._generate_windows_installer_script(origin)
        self.assertIn(origin, ps_script)
        self.assertIn("/api/enroll/request", ps_script)
        self.assertIn("Invoke-RestMethod", ps_script)

        # Test update scripts
        sh_update = fm._generate_linux_update_script(origin)
        self.assertIn(origin, sh_update)
        self.assertIn("/api/installer/download/soar-agent", sh_update)
        self.assertIn("systemctl restart soar-agent", sh_update)
        self.assertNotIn("/api/enroll/request", sh_update)

        ps_update = fm._generate_windows_update_script(origin)
        self.assertIn(origin, ps_update)
        self.assertIn("soar-agent.exe", ps_update)
        self.assertIn("Start-ScheduledTask", ps_update)
        self.assertNotIn("/api/enroll/request", ps_update)

        mac_update = fm._generate_macos_update_script(origin)
        self.assertIn(origin, mac_update)
        self.assertIn("launchctl", mac_update)
        self.assertNotIn("/api/enroll/request", mac_update)

    def test_07_pending_capacity_limit(self):
        from fleet.enrollment import EnrollmentCapacityError

        cur_pending = len(fm._enroll_requests_list(status_filter="pending"))
        req = fm._enroll_request_create(
            hostname="cap-ok", os_name="linux", max_pending=cur_pending + 1
        )
        with self.assertRaises(EnrollmentCapacityError):
            fm._enroll_request_create(
                hostname="cap-blocked", os_name="linux", max_pending=cur_pending + 1
            )
        # Setelah satu pending di-reject, kapasitas terbuka kembali
        fm._enroll_request_reject(req["request_id"], rejected_by="admin_test")
        req2 = fm._enroll_request_create(
            hostname="cap-reopen", os_name="linux", max_pending=cur_pending + 1
        )
        self.assertEqual(req2["status"], "pending")
        fm._enroll_request_reject(req2["request_id"], rejected_by="admin_test")

    def test_08_client_ip_from_headers_trust_boundary(self):
        from fleet.security import client_ip_from_headers

        # Proxy loopback & Docker bridge mempercayai CF-Connecting-IP valid
        self.assertEqual(
            client_ip_from_headers({"CF-Connecting-IP": "203.0.113.10"}, "127.0.0.1"),
            "203.0.113.10",
        )
        self.assertEqual(
            client_ip_from_headers({"CF-Connecting-IP": "2001:db8::1"}, "172.18.0.3"),
            "2001:db8::1",
        )
        # Header tidak valid atau peer LAN non-proxy ditolak (anti-spoof)
        self.assertEqual(
            client_ip_from_headers({"CF-Connecting-IP": "not-an-ip"}, "127.0.0.1"),
            "127.0.0.1",
        )
        self.assertEqual(
            client_ip_from_headers({"CF-Connecting-IP": "203.0.113.10"}, "192.168.1.50"),
            "192.168.1.50",
        )

    def test_static_agent_revocation_persists_across_restart_reload(self):
        from contextlib import closing

        with fm._fleet_locks.STATE_LOCK:
            fm.FLEET_AGENT_POLL_TOKENS["888"] = "static-tok-" + ("x" * 32)
            fm.HEARTBEATS["888"] = {"id": "888", "name": "static-node", "last_seen": 9999999999}
        fm._fleet_enroll.enroll_agent_revoke(
            fm._db,
            fm.FLEET_AGENT_POLL_TOKENS,
            fm.HEARTBEATS,
            fm.COMMANDS,
            fm._save_state,
            fm._valid_agent_id,
            "888",
            revoked_by="admin",
        )
        # Simulasi restart: muat ulang token static dari env lalu jalankan _load_enrolled_agents
        with fm._fleet_locks.STATE_LOCK:
            fm.FLEET_AGENT_POLL_TOKENS["888"] = "static-tok-" + ("x" * 32)
        with closing(fm._db()) as conn:
            fm._load_enrolled_agents(conn)
        self.assertNotIn("888", fm.FLEET_AGENT_POLL_TOKENS)

    def test_enroll_claim_status_one_time_token_atomic(self):
        created = fm._enroll_request_create(
            hostname="host-atomic", os_name="linux", arch="x86_64", ip="10.0.0.55"
        )
        req_id = created["request_id"]
        secret = created["claim_secret"]
        fm._enroll_request_approve(req_id=req_id, approved_by="admin")
        first_data, first_code, _ = fm._enroll_claim_status(req_id, secret)
        second_data, second_code, _ = fm._enroll_claim_status(req_id, secret)
        self.assertEqual(first_code, 200)
        self.assertTrue(first_data["poll_token"])
        self.assertEqual(second_code, 200)
        self.assertIsNone(second_data["poll_token"])

    def test_windows_scripts_prevent_battery_and_timeout_kills(self):
        required_flags = (
            "-AllowStartIfOnBatteries",
            "-DontStopIfGoingOnBatteries",
            "-ExecutionTimeLimit (New-TimeSpan -Seconds 0)",
        )
        install_ps1 = fm._generate_windows_installer_script("https://str8.example.com")
        update_ps1 = fm._generate_windows_update_script("https://str8.example.com")
        for flag in required_flags:
            self.assertIn(flag, install_ps1)
            self.assertIn(flag, update_ps1)

        repo_root = Path(__file__).resolve().parent.parent
        for rel in ("deploy/install-agent-windows.ps1", "deploy/bundle/install-agent-windows.ps1"):
            txt = (repo_root / rel).read_text(encoding="utf-8")
            for flag in required_flags:
                self.assertIn(flag, txt, msg=f"Missing {flag} in {rel}")


if __name__ == "__main__":
    unittest.main()
