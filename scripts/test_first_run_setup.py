#!/usr/bin/env python3
"""Unit test untuk First-Run Admin Setup via WUI (/api/auth/setup)."""

import importlib.util
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

_TEST_DIR = tempfile.TemporaryDirectory()
os.environ["FLEET_EVENTS_DB"] = os.path.join(_TEST_DIR.name, "test-first-run.db")
os.environ["FLEET_COMMAND_TOKEN"] = "test-command-token-first-run-123456"
os.environ["FLEET_BOOTSTRAP_ADMIN_PASSWORD"] = ""
os.environ["ADMIN_INITIAL_PASSWORD"] = ""
os.environ["FLEET_WEB_FIRST_RUN_SETUP"] = "true"

MODULE_PATH = Path(__file__).with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor_first_run", MODULE_PATH)
assert SPEC and SPEC.loader
fm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fm)


class TestFirstRunSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp_dir = tempfile.TemporaryDirectory()
        cls._orig_events_db = fm.EVENTS_DB
        cls._orig_cmd_token = fm.FLEET_COMMAND_TOKEN
        cls._env_patcher = mock.patch.dict(
            os.environ,
            {
                "FLEET_EVENTS_DB": os.path.join(cls._tmp_dir.name, "test-first-run.db"),
                "FLEET_COMMAND_TOKEN": "test-command-token-first-run-123456",
                "FLEET_BOOTSTRAP_ADMIN_PASSWORD": "",
                "ADMIN_INITIAL_PASSWORD": "",
                "FLEET_WEB_FIRST_RUN_SETUP": "true",
            },
            clear=False,
        )
        cls._env_patcher.start()
        fm.EVENTS_DB = os.environ["FLEET_EVENTS_DB"]
        fm.FLEET_COMMAND_TOKEN = os.environ["FLEET_COMMAND_TOKEN"]
        fm._event_store_init()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), fm.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        fm.EVENTS_DB = cls._orig_events_db
        fm.FLEET_COMMAND_TOKEN = cls._orig_cmd_token
        cls._env_patcher.stop()
        cls._tmp_dir.cleanup()

    def _req(self, method, path, payload=None, auth=True):
        headers = {}
        data = None
        if auth:
            headers["Authorization"] = f"Bearer {fm.FLEET_COMMAND_TOKEN}"
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            return he.code, json.loads(he.read().decode("utf-8"))

    def test_01_empty_users_triggers_setup_required_without_bootstrap_file(self):
        cred_file = Path(_TEST_DIR.name) / ".bootstrap-admin-credentials"
        self.assertFalse(cred_file.exists())
        self.assertEqual(fm._user_list(), [])

        st_unauth, _ = self._req("GET", "/api/auth/setup", auth=False)
        self.assertEqual(st_unauth, 401)

        st, body = self._req("GET", "/api/auth/setup")
        self.assertEqual(st, 200)
        self.assertTrue(body["setup_required"])
        self.assertEqual(body["user_count"], 0)

    def test_02_validation_rejects_weak_password_and_bad_email(self):
        st_pw, _ = self._req(
            "POST",
            "/api/auth/setup",
            {"username": "admin", "password": "short", "email": "admin@company.com"},
        )
        self.assertEqual(st_pw, 400)

        st_email, _ = self._req(
            "POST",
            "/api/auth/setup",
            {"username": "admin", "password": "StrongPassword123!", "email": "not-an-email"},
        )
        self.assertEqual(st_email, 400)

    def test_03_disabled_web_setup_returns_403(self):
        with mock.patch.dict(os.environ, {"FLEET_WEB_FIRST_RUN_SETUP": "false"}, clear=False):
            st, _ = self._req(
                "POST",
                "/api/auth/setup",
                {"username": "admin", "password": "StrongPassword123!"},
            )
            self.assertEqual(st, 403)

    def test_04_creates_first_admin_once_and_locks_setup_permanently(self):
        st, body = self._req(
            "POST",
            "/api/auth/setup",
            {
                "username": "secadmin",
                "password": "StrongPassword123!",
                "email": "sec@company.com",
                "name": "Security Admin",
            },
        )
        self.assertEqual(st, 201)
        self.assertTrue(body["success"])
        self.assertEqual(body["user"]["username"], "secadmin")
        self.assertEqual(body["user"]["role"], "admin")
        self.assertEqual(body["user"]["email"], "sec@company.com")

        # Subsequent status check reports setup_required=False
        st_after, body_after = self._req("GET", "/api/auth/setup")
        self.assertEqual(st_after, 200)
        self.assertFalse(body_after["setup_required"])
        self.assertEqual(body_after["user_count"], 1)

        # Second POST attempt must fail with 409 Conflict
        st_dup, _ = self._req(
            "POST",
            "/api/auth/setup",
            {"username": "attacker", "password": "StrongPassword123!"},
        )
        self.assertEqual(st_dup, 409)

        # Created user can authenticate normally
        auth_user = fm._user_authenticate("secadmin", "StrongPassword123!")
        self.assertIsNotNone(auth_user)
        self.assertEqual(auth_user["role"], "admin")


if __name__ == "__main__":
    unittest.main()
