#!/usr/bin/env python3
"""Unit tests untuk scripts/alert-log.py (unittest.TestCase, offline)."""
import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def load_mod():
    spec = importlib.util.spec_from_file_location("alog", os.path.join(HERE, "alert-log.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def _post(url, obj, headers=None):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(obj).encode("utf-8"), headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def _expect_error(method, url, obj=None, headers=None):
    try:
        if method == "GET":
            _get(url, headers)
        else:
            _post(url, obj, headers)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)
    return None, None


class TestAlertLog(unittest.TestCase):
    def setUp(self):
        self.M = load_mod()
        self.tmp = tempfile.mkdtemp()
        self.M.LOG_FILE = os.path.join(self.tmp, "tg.jsonl")
        self.M.DECISION_FILE = os.path.join(self.tmp, "decisions.json")
        self.M.DECISION_AUDIT_FILE = os.path.join(self.tmp, "decisions-audit.jsonl")
        self.M.LOG_TOKEN = "secret-alert-log-token-32-chars-ok"
        self.M.DEV_INSECURE = False
        self.M.DECISIONS.clear()
        self.auth = {"Authorization": f"Bearer {self.M.LOG_TOKEN}"}
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), self.M.Handler)
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        time.sleep(0.1)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_auth_fail_closed_and_healthz_open(self):
        self.assertEqual(_get(self.base + "/healthz").get("status"), "ok")
        code, _ = _expect_error("GET", self.base + "/log")
        self.assertEqual(code, 401)
        code, _ = _expect_error("POST", self.base + "/log", {"workflow": "x"})
        self.assertEqual(code, 401)
        code, _ = _expect_error("GET", self.base + "/stats")
        self.assertEqual(code, 401)
        # Fail-closed bila LOG_TOKEN kosong dan DEV_INSECURE=False
        self.M.LOG_TOKEN = ""
        code, _ = _expect_error("POST", self.base + "/log", {"workflow": "x"})
        self.assertEqual(code, 401)

    def test_log_and_stats(self):
        r = _post(
            self.base + "/log",
            {"ts": "2026-10-08T22:00:00Z", "workflow": "Deteksi Malware", "severity": "HIGH"},
            self.auth,
        )
        self.assertEqual(r.get("stored"), 1)
        _post(
            self.base + "/log",
            [
                {"workflow": "Deteksi Phishing", "severity": "CRITICAL"},
                {"workflow": "Deteksi Malware", "severity": "CRITICAL"},
            ],
            self.auth,
        )
        lg = _get(self.base + "/log?limit=10", self.auth)
        self.assertEqual(lg.get("count"), 3)
        self.assertEqual(lg["items"][-1].get("severity"), "CRITICAL")
        st = _get(self.base + "/stats", self.auth)
        self.assertEqual(st.get("total"), 3)
        self.assertEqual(st["by_severity"].get("CRITICAL"), 2)
        self.assertEqual(st["by_workflow"].get("Deteksi Malware"), 2)

    def test_hitl_decision_lifecycle_and_multi_agent_isolation(self):
        h = "a" * 64
        r1 = _post(
            self.base + "/decision/pending",
            {
                "hash": h, "agent_id": "010", "filepath": "/home/u1/Downloads/evil.exe",
                "severity": "HIGH", "tier": "hitl-review", "hitl": True, "deadline_secs": 900,
            },
            self.auth,
        )
        r2 = _post(
            self.base + "/decision/pending",
            {
                "hash": h, "agent_id": "011", "filepath": "/home/u2/Downloads/evil.exe",
                "severity": "HIGH", "tier": "hitl-review", "hitl": True, "deadline_secs": 900,
            },
            self.auth,
        )
        self.assertTrue(r1["ok"] and r2["ok"])
        self.assertNotEqual(r1["did"], r2["did"])
        pend = _get(self.base + "/decision/pending", self.auth)
        self.assertEqual(pend["count"], 2)

        # Prefix 1 karakter harus ditolak (anti-short-prefix resolve)
        res_short = _post(
            self.base + "/decision/resolve",
            {"hash": "a", "action": "quarantine", "by": "analyst"},
            self.auth,
        )
        self.assertFalse(res_short.get("found"))

        # Resolve spesifik agent 010 memakai did
        res1 = _post(
            self.base + "/decision/resolve",
            {"hash": r1["did"], "action": "quarantine", "by": "analyst"},
            self.auth,
        )
        self.assertTrue(res1["ok"] and res1["found"])
        self.assertEqual(res1["agent_id"], "010")
        self.assertEqual(res1["filepath"], "/home/u1/Downloads/evil.exe")

        # Agent 011 masih pending dan tidak tertimpa
        pend2 = _get(self.base + "/decision/pending", self.auth)
        self.assertEqual(pend2["count"], 1)
        self.assertEqual(pend2["items"][0]["agent_id"], "011")

    def _pend(self, path, h="a" * 64):
        return _post(
            self.base + "/decision/pending",
            {"hash": h, "agent_id": "010", "filepath": path, "severity": "MEDIUM", "hitl": True},
            self.auth,
        )

    def _resolve(self, **body):
        return _post(self.base + "/decision/resolve", {"agent_id": "010", "by": "analyst", **body}, self.auth)

    def _open_paths(self):
        items = _get(self.base + "/decision/pending", self.auth)["items"]
        return sorted(i["filepath"] for i in items)

    def test_each_copy_of_same_file_gets_its_own_review(self):
        h = "a" * 64
        first, second = self._pend("/tmp/a.sh"), self._pend("/tmp/b.sh")
        self.assertNotEqual(first["did"], second["did"])
        self.assertEqual(self._pend("/tmp/a.sh")["did"], first["did"])
        self.assertEqual(self._open_paths(), ["/tmp/a.sh", "/tmp/b.sh"])

        # A hash alone cannot say which copy is meant
        code, _ = _expect_error(
            "POST", self.base + "/decision/resolve",
            {"hash": h, "agent_id": "010", "action": "quarantine"}, self.auth,
        )
        self.assertEqual(code, 400)

        # The dashboard sends both did and hash: the did decides
        res = self._resolve(hash=h, did=first["did"], action="quarantine")
        self.assertEqual(res["filepath"], "/tmp/a.sh")
        self.assertEqual(self._open_paths(), ["/tmp/b.sh"])

        # Only one copy is still open, so the hash is enough again
        self.assertEqual(self._resolve(hash=h, action="quarantine")["filepath"], "/tmp/b.sh")
        self.assertEqual(self._open_paths(), [])

    def test_false_positive_closes_every_copy_on_that_agent(self):
        first = self._pend("/tmp/a.sh")
        second = self._pend("/tmp/b.sh")
        self._pend("/tmp/other.sh", h="b" * 64)
        self._resolve(did=first["did"], action="false_positive")
        self.assertEqual(self._open_paths(), ["/tmp/other.sh"])
        self.assertTrue(self._resolve(did=second["did"], action="quarantine")["duplicate"])

    def test_reviews_saved_by_older_versions_keep_their_id(self):
        h = "a" * 64
        old = {
            "key": f"010:{h}", "hash": h, "did": self.M._decision_did("010", h), "hitl": True,
            "agent_id": "010", "filepath": "/tmp/a.sh", "severity": "MEDIUM",
            "created_ts": time.time(), "status": "pending",
        }
        with open(self.M.DECISION_FILE, "w", encoding="utf-8") as f:
            json.dump({"decisions": {old["key"]: old}}, f)
        self.M.DECISIONS.update(self.M._load_decisions())
        self.assertEqual(self._pend("/tmp/a.sh")["did"], old["did"])
        self.assertEqual(self._open_paths(), ["/tmp/a.sh"])

    def test_process_chain_review_stays_one_per_rule(self):
        for image in ("/usr/bin/curl", "/usr/bin/wget"):
            self._pend(image, h="chain:110053:010")
        self.assertEqual(self._open_paths(), ["/usr/bin/wget"])

    def test_expiry_persisted_and_cannot_resolve(self):
        h = "f" * 64
        key = f"010:{h}"
        self.M.DECISIONS[key] = {
            "key": key, "hash": h, "did": self.M._decision_did("010", h), "hitl": True,
            "agent_id": "010", "filepath": "/tmp/old.bin",
            "created_ts": time.time() - self.M.DECISION_TTL_SECS - 10,
            "deadline_ts": time.time() - 1000, "status": "pending",
        }
        items = _get(self.base + "/decision/pending?all=1", self.auth)["items"]
        self.assertTrue(any(i.get("hash") == h and i.get("status") == "expired" for i in items))
        # Status expired terpersist di memory/state dan tidak bisa di-resolve
        self.assertEqual(self.M.DECISIONS[key]["status"], "expired")
        code, body = _expect_error(
            "POST",
            self.base + "/decision/resolve",
            {"hash": h, "action": "quarantine", "by": "analyst"},
            self.auth,
        )
        self.assertEqual(code, 400)
        self.assertIn("kedaluwarsa", body.get("error", ""))

    def test_info_and_non_hitl_never_enter_pending_or_sla(self):
        # 1) Event INFO (bahkan bila dikirim hitl=True) dipaksa non-HITL / observed
        h_info = "1" * 64
        r_info = _post(
            self.base + "/decision/pending",
            {
                "hash": h_info, "agent_id": "009", "agent_name": "nixbox",
                "filepath": "/home/ravi/Downloads/.org.chromium.Chromium.ii4jt3",
                "filename": ".org.chromium.Chromium.ii4jt3",
                "severity": "INFO", "tier": "observe", "hitl": True, "deadline_secs": 900,
            },
            self.auth,
        )
        self.assertTrue(r_info["ok"])
        self.assertEqual(r_info["status"], "observed")
        self.assertIsNone(r_info["deadline_ts"])

        # 2) Legacy record INFO dengan status=pending di state juga harus tersaring
        h_legacy_info = "2" * 64
        k_legacy = f"009:{h_legacy_info}"
        self.M.DECISIONS[k_legacy] = {
            "key": k_legacy, "hash": h_legacy_info, "did": self.M._decision_did("009", h_legacy_info),
            "hitl": False, "agent_id": "009", "filepath": "/tmp/.org.chromium.Chromium.old",
            "severity": "INFO", "created_ts": time.time() - 2000,
            "deadline_ts": None, "status": "pending",
        }

        # 3) Event auto-critical (non-HITL) tetap tercatat di ?all=1 dan bisa di-resolve FP
        h_auto = "3" * 64
        r_auto = _post(
            self.base + "/decision/pending",
            {
                "hash": h_auto, "agent_id": "009", "filepath": "/tmp/evil.exe",
                "severity": "CRITICAL", "tier": "auto-critical", "hitl": False, "deadline_secs": 0,
            },
            self.auth,
        )
        self.assertEqual(r_auto["status"], "observed")

        for q in ("", "?overdue=1", "?overdue_only=1"):
            res = _get(self.base + "/decision/pending" + q, self.auth)
            self.assertEqual(res["count"], 0, f"Seharusnya kosong untuk query {q!r}, dapat {res}")

        all_items = _get(self.base + "/decision/pending?all=1", self.auth)["items"]
        self.assertEqual(len(all_items), 3)

        fp_res = _post(
            self.base + "/decision/resolve",
            {"hash": r_auto["did"], "action": "false_positive", "by": "analyst"},
            self.auth,
        )
        self.assertTrue(fp_res["ok"] and fp_res["found"])

    def test_overdue_alias_and_escalate_suppresses_repeat(self):
        h_hitl = "4" * 64
        k_hitl = f"009:{h_hitl}"
        self.M.DECISIONS[k_hitl] = {
            "key": k_hitl, "hash": h_hitl, "did": self.M._decision_did("009", h_hitl),
            "hitl": True, "agent_id": "009", "filepath": "/tmp/unknown.exe",
            "severity": "MEDIUM", "created_ts": time.time() - 1200,
            "deadline_ts": time.time() - 300, "status": "pending",
        }
        ov1 = _get(self.base + "/decision/pending?overdue=1", self.auth)
        ov2 = _get(self.base + "/decision/pending?overdue_only=1", self.auth)
        self.assertEqual(ov1["count"], 1)
        self.assertEqual(ov2["count"], 1)

        esc = _post(
            self.base + "/decision/escalate",
            {"hash": ov1["items"][0]["did"], "agent_id": "009"},
            self.auth,
        )
        self.assertTrue(esc["ok"])
        self.assertEqual(_get(self.base + "/decision/pending?overdue=1", self.auth)["count"], 0)
        self.assertEqual(_get(self.base + "/decision/pending?overdue_only=1", self.auth)["count"], 0)

    def test_phishing_sinkhole_decision_pending_and_resolve(self):
        reg = _post(
            self.base + "/decision/pending",
            {
                "hash": "phish:0123456789abcdef",
                "agent_id": "009",
                "agent_name": "nixbox",
                "filepath": "https://login-fake.example.test/auth",
                "filename": "login-fake.example.test",
                "severity": "MEDIUM",
                "tier": "hitl-phish-review",
                "action_kind": "sinkhole",
                "hitl": True,
                "deadline_secs": 900,
                "workflow": "Deteksi Phishing",
            },
            self.auth,
        )
        self.assertTrue(reg["ok"])
        res = _post(
            self.base + "/decision/resolve",
            {"hash": reg["did"], "action": "sinkhole", "by": "analyst"},
            self.auth,
        )
        self.assertTrue(res["ok"] and res["found"])
        self.assertEqual(res["action"], "sinkhole")
        self.assertEqual(res["filepath"], "https://login-fake.example.test/auth")

    def test_repending_preserves_escalated_status(self):
        h = "f" * 64
        reg = _post(
            self.base + "/decision/pending",
            {
                "hash": h,
                "agent_id": "010",
                "filepath": "/tmp/esc.bin",
                "severity": "MEDIUM",
                "hitl": True,
                "deadline_secs": 300,
            },
            self.auth,
        )
        self.assertEqual(reg["status"], "pending")
        esc = _post(
            self.base + "/decision/escalate",
            {"hash": reg["did"], "agent_id": "010"},
            self.auth,
        )
        self.assertTrue(esc["ok"])
        self.assertTrue(esc.get("escalated_at"))
        reg2 = _post(
            self.base + "/decision/pending",
            {
                "hash": h,
                "agent_id": "010",
                "filepath": "/tmp/esc.bin",
                "severity": "MEDIUM",
                "hitl": True,
                "deadline_secs": 300,
            },
            self.auth,
        )
        self.assertEqual(reg2["status"], "escalated")
        self.assertEqual(reg2["deadline_ts"], reg["deadline_ts"])


if __name__ == "__main__":
    unittest.main()
