import importlib.util
import json
import os
import tempfile
import threading
import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone
from http.server import HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

# Heartbeat menulis roster ke STATE_FILE; arahkan ke temp agar test tidak
# mengotori scripts/.fleet-state.json.
os.environ.setdefault(
    "FLEET_STATE_FILE",
    os.path.join(tempfile.mkdtemp(prefix="fleet-test-"), "fleet-state.json"),
)
# Riwayat event (SQLite) juga ke temp agar test tidak mengotori scripts/.
os.environ.setdefault(
    "FLEET_EVENTS_DB",
    os.path.join(tempfile.mkdtemp(prefix="fleet-events-"), "events.db"),
)
os.environ["FLEET_COMMAND_TOKEN"] = "command-" + "a" * 48
os.environ["FLEET_AGENT_POLL_TOKENS_JSON"] = json.dumps(
    {
        "009": "poll-" + "b" * 48,
        "010": "poll-" + "c" * 48,
    }
)

MODULE_PATH = Path(__file__).with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor", MODULE_PATH)
assert SPEC and SPEC.loader
fleet_monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fleet_monitor)
fleet_monitor._event_store_init()


class _ApiTestCase(unittest.TestCase):
    """Harness HTTP bersama: server di port acak + helper request()."""

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), fleet_monitor.Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, method, path, body=None, token=None):
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        try:
            with urlopen(request, timeout=2) as response:
                return response.status, response.headers, json.loads(response.read())
        except HTTPError as error:
            body = error.read()
            error.close()
            return error.code, error.headers, json.loads(body)


class CommandApiTests(_ApiTestCase):
    def setUp(self):
        fleet_monitor.COMMANDS.clear()

    def test_runtime_rejects_equal_command_and_poll_tokens(self):
        original_command = fleet_monitor.FLEET_COMMAND_TOKEN
        original_poll = fleet_monitor.FLEET_AGENT_POLL_TOKENS
        fleet_monitor.FLEET_COMMAND_TOKEN = "same-" + "a" * 48
        fleet_monitor.FLEET_AGENT_POLL_TOKENS = {
            "009": fleet_monitor.FLEET_COMMAND_TOKEN
        }
        try:
            with self.assertRaises(RuntimeError):
                fleet_monitor._validate_runtime_secrets()
        finally:
            fleet_monitor.FLEET_COMMAND_TOKEN = original_command
            fleet_monitor.FLEET_AGENT_POLL_TOKENS = original_poll

    def test_empty_runtime_command_token_never_authorizes(self):
        original = fleet_monitor.FLEET_COMMAND_TOKEN
        fleet_monitor.FLEET_COMMAND_TOKEN = ""
        try:
            status, _, _ = self.request(
                "POST",
                "/api/commands",
                {"agent_id": "009", "action": "scan", "target": "/home/ravi/Downloads"},
                "",
            )
        finally:
            fleet_monitor.FLEET_COMMAND_TOKEN = original

        self.assertEqual(status, 401)

    def test_post_requires_command_token(self):
        status, headers, body = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "scan", "target": "/home/ravi/Downloads"},
        )

        self.assertEqual(status, 401)
        self.assertEqual(headers["WWW-Authenticate"], "Bearer")
        self.assertEqual(body["error"], "unauthorized")

    def test_post_queues_valid_command_with_token(self):
        status, _, body = self.request(
            "POST",
            "/api/commands",
            {
                "agent_id": "009",
                "action": "quarantine",
                "target": "/home/ravi/Downloads/eicar.com",
                "by": "dashboard",
            },
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )

        self.assertEqual(status, 200)
        self.assertEqual(
            body, {"status": "queued", "agent_id": "009", "action": "quarantine"}
        )
        self.assertEqual(fleet_monitor.COMMANDS["009"][0]["by"], "dashboard")

        # Uji aksi restore
        status_res, _, body_res = self.request(
            "POST",
            "/api/commands",
            {
                "agent_id": "009",
                "action": "restore",
                "target": "/home/ravi/Downloads/eicar.com",
                "by": "dashboard",
            },
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(status_res, 200)
        self.assertEqual(
            body_res, {"status": "queued", "agent_id": "009", "action": "restore"}
        )

    def test_post_rejects_invalid_target(self):
        status, _, body = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "scan", "target": "/home/ravi/../etc"},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )

        self.assertEqual(status, 400)
        self.assertIn("path absolut", body["error"])

    def test_get_requires_poll_token_and_drains_once(self):
        self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "sinkhole", "target": "evil.example"},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        status, _, _ = self.request("GET", "/api/commands?agent_id=009")
        self.assertEqual(status, 401)

        status, _, body = self.request(
            "GET",
            "/api/commands?agent_id=009",
            token=fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"],
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(body["commands"]), 1)
        self.assertEqual(fleet_monitor.COMMANDS, {})

    def test_webhook_events_receive_unique_ids(self):
        payload = {
            "agent": "009",
            "agent_id": "009",
            "path": "/home/user/Downloads/eicar.com",
            "hash": "a" * 64,
        }
        # Tanpa token harus ditolak 401
        unauth = self.request("POST", "/webhook-log", payload)
        self.assertEqual(unauth[0], 401)
        first = self.request("POST", "/webhook-log", payload, fleet_monitor.FLEET_COMMAND_TOKEN)
        second = self.request("POST", "/webhook-log", payload, fleet_monitor.FLEET_COMMAND_TOKEN)
        first_event = fleet_monitor.EVENTS[-2]
        second_event = fleet_monitor.EVENTS[-1]

        self.assertEqual(first[0], 200)
        self.assertEqual(second[0], 200)
        self.assertTrue(first[2].get("id"))
        self.assertNotEqual(first_event["id"], second_event["id"])

    def test_webhook_log_persists_ai_verdict_and_rule_fields(self):
        payload = {
            "agent": "nixbox",
            "agent_id": "009",
            "path": "/home/ravi/Downloads/trojan.exe",
            "hash": "60a62374" + "0" * 56,
            "severity": "HIGH",
            "status": "detected",
            "verdict": "MALICIOUS",
            "ai": "Trojan terdeteksi 16/71 oleh VirusTotal, segera karantina.",
            "rule_id": "100003",
            "rule_level": 8,
            "rule_desc": "Double extension executable",
        }
        status, _, body = self.request(
            "POST", "/webhook-log", payload, fleet_monitor.FLEET_COMMAND_TOKEN
        )
        self.assertEqual(status, 200)
        self.assertTrue(body.get("id"))
        ev = fleet_monitor.EVENTS[-1]
        self.assertEqual(ev["verdict"], "MALICIOUS")
        self.assertEqual(ev["ai"], payload["ai"])
        self.assertEqual(ev["rule_id"], "100003")
        self.assertEqual(ev["rule_level"], 8)
        self.assertEqual(ev["rule_desc"], "Double extension executable")
        conn = fleet_monitor._db()
        try:
            row = conn.execute(
                "SELECT ai, verdict, rule_id, rule_level, rule_desc FROM events WHERE id = ?",
                (body["id"],),
            ).fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(row["ai"], payload["ai"])
        self.assertEqual(row["verdict"], "MALICIOUS")
        self.assertEqual(row["rule_id"], "100003")
        self.assertEqual(row["rule_level"], 8)
        self.assertEqual(row["rule_desc"], "Double extension executable")

    def test_post_rejects_unregistered_agent(self):
        status, _, _ = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "011", "action": "scan", "target": "/home/ravi/Downloads"},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )

        self.assertEqual(status, 404)

    def test_agent_token_cannot_poll_another_agent(self):
        status, _, _ = self.request(
            "GET",
            "/api/commands?agent_id=010",
            token=fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"],
        )

        self.assertEqual(status, 401)

    def test_sinkhole_rejects_ip_literal(self):
        status, _, _ = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "sinkhole", "target": "127.0.0.1"},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )

        self.assertEqual(status, 400)

    def test_post_rejects_oversized_body(self):
        request = Request(
            f"{self.base_url}/api/commands",
            data=b"x" * (fleet_monitor.COMMAND_BODY_MAX + 1),
            headers={
                "Authorization": f"Bearer {fleet_monitor.FLEET_COMMAND_TOKEN}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with self.assertRaises(HTTPError) as context:
            urlopen(request, timeout=2)

        self.assertEqual(context.exception.code, 413)
        context.exception.close()

    def test_command_response_does_not_allow_cross_origin(self):
        status, headers, _ = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "scan", "target": "/home/ravi/Downloads"},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )

        self.assertEqual(status, 200)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_vt_cache_preserves_threat_label_and_categories(self):
        sample_hash = "d" * 64
        st_store, _, body_store = self.request(
            "POST",
            "/api/vt-cache/store",
            {
                "hash": sample_hash,
                "stats": {"malicious": 16, "suspicious": 0, "undetected": 55, "harmless": 0, "timeout": 0},
                "threat_label": "trojan.yogi/gencirc",
                "threat_categories": ["trojan", "dropper"],
            },
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(st_store, 200)
        self.assertEqual(body_store["status"], "ok")

        st_look, _, body_look = self.request(
            "POST",
            "/api/vt-cache/lookup",
            {"hash": sample_hash},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(st_look, 200)
        self.assertTrue(body_look["hit"])
        self.assertEqual(body_look["malicious"], 16)
        self.assertEqual(body_look["threat_label"], "trojan.yogi/gencirc")
        self.assertEqual(body_look["threat_categories"], ["trojan", "dropper"])


class RegistrationDateTests(_ApiTestCase):
    """Heartbeat Rust -> "Registration date" (first_seen) gaya Wazuh."""

    def setUp(self):
        fleet_monitor.HEARTBEATS.clear()

    def test_heartbeat_sets_and_preserves_first_seen(self):
        payload = {"id": "009", "name": "agent-009", "os": "linux"}
        # Tanpa token agent harus ditolak 401
        st_unauth, _, _ = self.request("POST", "/api/heartbeat", payload)
        self.assertEqual(st_unauth, 401)

        tok = fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"]
        self.request("POST", "/api/heartbeat", payload, tok)
        first = fleet_monitor.HEARTBEATS["009"]["first_seen"]

        self.request("POST", "/api/heartbeat", payload, tok)
        entry = fleet_monitor.HEARTBEATS["009"]

        self.assertEqual(entry["first_seen"], first)
        self.assertGreaterEqual(entry["last_seen"], entry["first_seen"])

    def test_heartbeat_records_client_ip_from_trusted_proxy(self):
        tok = fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"]

        def heartbeat_ip(payload_ip, cf_ip):
            body = json.dumps({"id": "009", "name": "agent-009", "ip": payload_ip}).encode()
            headers = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
            if cf_ip:
                headers["CF-Connecting-IP"] = cf_ip
            req = Request(
                f"{self.base_url}/api/heartbeat", data=body, headers=headers, method="POST"
            )
            with urlopen(req, timeout=2) as resp:
                self.assertEqual(resp.status, 200)
            return fleet_monitor.HEARTBEATS["009"]["ip"]

        # Lewat tunnel: IP asli dari Cloudflare, bukan IP container dashboard.
        self.assertEqual(heartbeat_ip("", "203.0.113.10"), "203.0.113.10")
        self.assertEqual(heartbeat_ip("", None), "127.0.0.1")
        self.assertEqual(heartbeat_ip("", "bukan-ip"), "127.0.0.1")
        # IP yang dilaporkan agent sendiri tetap diutamakan.
        self.assertEqual(heartbeat_ip("192.0.2.7", "203.0.113.10"), "192.0.2.7")

    def test_build_fleet_emits_regdate_from_first_seen(self):
        tok = fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"]
        self.request(
            "POST", "/api/heartbeat", {"id": "009", "name": "agent-009", "os": "linux"}, tok
        )

        original_fetch = fleet_monitor.fetch_wazuh_agents
        original_http = fleet_monitor.check_http
        fleet_monitor.fetch_wazuh_agents = lambda cfg: []
        fleet_monitor.check_http = lambda url: False
        try:
            data = fleet_monitor.build_fleet(
                {"gemini_key": "", "n8n_url": "http://127.0.0.1:1"}
            )
        finally:
            fleet_monitor.fetch_wazuh_agents = original_fetch
            fleet_monitor.check_http = original_http

        agent = next(a for a in data["agents"] if a["id"] == "009")
        expected = datetime.fromtimestamp(
            fleet_monitor.HEARTBEATS["009"]["first_seen"], fleet_monitor.WITA
        ).isoformat()
        self.assertNotEqual(agent["regDate"], "-")
        self.assertEqual(agent["regDate"], expected)

    def test_heartbeat_and_build_fleet_preserve_os_detail_and_arch(self):
        tok = fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"]
        self.request(
            "POST",
            "/api/heartbeat",
            {
                "id": "009",
                "name": "nixbox",
                "os": "linux",
                "os_detail": "NixOS 27.05 (Axolotl)",
                "arch": "x86_64",
            },
            tok,
        )

        original_fetch = fleet_monitor.fetch_wazuh_agents
        original_http = fleet_monitor.check_http
        fleet_monitor.fetch_wazuh_agents = lambda cfg: []
        fleet_monitor.check_http = lambda url: False
        try:
            data = fleet_monitor.build_fleet(
                {"gemini_key": "", "n8n_url": "http://127.0.0.1:1"}
            )
        finally:
            fleet_monitor.fetch_wazuh_agents = original_fetch
            fleet_monitor.check_http = original_http

        agent = next(a for a in data["agents"] if a["id"] == "009")
        self.assertEqual(agent["os"], "linux")
        self.assertEqual(agent["os_detail"], "NixOS 27.05 (Axolotl)")
        self.assertEqual(agent["arch"], "x86_64")


def _clear_events():
    conn = fleet_monitor._db()
    try:
        conn.execute("DELETE FROM events")
        conn.commit()
    finally:
        conn.close()


class EventStoreTests(_ApiTestCase):
    """Riwayat durable: insert/query rentang, retensi, cap baris (SQLite)."""

    def setUp(self):
        _clear_events()

    def test_insert_dan_query_rentang(self):
        now = datetime.now(fleet_monitor.WITA)
        fleet_monitor._event_store_insert(
            {"ts": (now - timedelta(days=40)).isoformat(), "agent_id": "009",
             "path": "/old", "severity": "HIGH"}
        )
        fleet_monitor._event_store_insert(
            {"ts": now.isoformat(), "agent_id": "009", "path": "/new",
             "severity": "CRITICAL"}
        )

        rows = fleet_monitor._event_store_query(
            since=(now - timedelta(days=1)).isoformat()
        )

        self.assertEqual([r["path"] for r in rows], ["/new"])
        self.assertEqual(rows[0]["source"], "soar")

    def test_normalisasi_ts_ke_utc(self):
        self.assertEqual(
            fleet_monitor._to_utc_iso("2026-09-30T10:00:00+08:00"),
            fleet_monitor._to_utc_iso("2026-09-30T02:00:00Z"),
        )
        self.assertTrue(fleet_monitor._to_utc_iso("2026-09-30T10:00:00+08:00").endswith("Z"))
        self.assertEqual(
            fleet_monitor._to_utc_iso("2026-05-16T20:08:00.000+0000"),
            fleet_monitor._to_utc_iso("2026-05-16T20:08:00.000Z"),
        )

    def test_prune_retensi(self):
        now = datetime.now(fleet_monitor.WITA)
        fleet_monitor._event_store_insert(
            {"ts": (now - timedelta(days=fleet_monitor.EVENTS_RETENTION_DAYS + 5)).isoformat(),
             "agent_id": "009", "path": "/stale"}
        )
        fleet_monitor._event_store_insert(
            {"ts": now.isoformat(), "agent_id": "009", "path": "/fresh"}
        )

        fleet_monitor._event_store_prune(now)

        rows = fleet_monitor._event_store_query()
        self.assertEqual([r["path"] for r in rows], ["/fresh"])

    def test_prune_cap_baris(self):
        original = fleet_monitor.EVENTS_MAX_ROWS
        fleet_monitor.EVENTS_MAX_ROWS = 3
        try:
            now = datetime.now(fleet_monitor.WITA)
            for i in range(6):
                fleet_monitor._event_store_insert(
                    {"ts": (now + timedelta(seconds=i)).isoformat(),
                     "agent_id": "009", "path": f"/f{i}"}
                )
            fleet_monitor._event_store_prune(now)
            rows = fleet_monitor._event_store_query()
        finally:
            fleet_monitor.EVENTS_MAX_ROWS = original

        self.assertEqual(len(rows), 3)
        self.assertEqual([r["path"] for r in rows], ["/f5", "/f4", "/f3"])


class IndexerMappingTests(unittest.TestCase):
    def test_map_alert_wazuh(self):
        hit = {"_id": "abc", "_source": {
            "@timestamp": "2026-09-30T03:17:59.883Z",
            "rule": {"id": "110002", "level": 10, "description": "cmd->powershell"},
            "agent": {"id": "007", "name": "bali-handmade"},
            "data": {"sha256": "f" * 64, "path": "C:/x"},
        }}

        event = fleet_monitor._indexer_map(hit)

        self.assertEqual(event["severity"], "HIGH")
        self.assertEqual(event["agent_id"], "007")
        self.assertEqual(event["rule_level"], 10)
        self.assertEqual(event["source"], "wazuh")
        self.assertEqual(event["hash"], "f" * 64)

    def test_level_ke_severity(self):
        cases = ((12, "CRITICAL"), (11, "HIGH"), (7, "HIGH"), (6, "MEDIUM"), (3, "INFO"))
        for level, expected in cases:
            hit = {"_source": {"rule": {"level": level}, "agent": {}}}
            self.assertEqual(fleet_monitor._indexer_map(hit)["severity"], expected)


class MergeTests(unittest.TestCase):
    def test_dedup_buang_wazuh_yang_sudah_dienrich(self):
        soar = [{"agent_id": "009", "hash": "A" * 64, "path": "/x", "source": "soar"}]
        wazuh = [
            {"agent_id": "009", "hash": "a" * 64, "path": "/x", "source": "wazuh"},
            {"agent_id": "009", "hash": "b" * 64, "path": "/y", "source": "wazuh"},
        ]

        merged = fleet_monitor._merge_history(soar, wazuh, dedup=True)

        self.assertEqual(len(merged), 2)
        self.assertEqual({e["source"] for e in merged}, {"soar", "wazuh"})

    def test_tanpa_dedup_semua_masuk(self):
        merged = fleet_monitor._merge_history(
            [{"agent_id": "009", "hash": "a" * 64, "source": "soar"}],
            [{"agent_id": "009", "hash": "a" * 64, "source": "wazuh"}],
            dedup=False,
        )
        self.assertEqual(len(merged), 2)

    def test_dedup_path_hanya_dalam_satu_jam(self):
        soar = [{
            "agent_id": "009", "hash": "", "path": "/x",
            "ts": "2026-10-22T10:00:00Z", "source": "soar",
        }]
        wazuh = [
            {"agent_id": "009", "hash": "", "path": "/x",
             "ts": "2026-10-22T10:30:00Z", "source": "wazuh"},
            {"agent_id": "009", "hash": "", "path": "/x",
             "ts": "2026-10-22T18:00:00Z", "source": "wazuh"},
        ]
        merged = fleet_monitor._merge_history(soar, wazuh, dedup=True)
        self.assertEqual(len(merged), 2)
        self.assertEqual(
            sorted(e["ts"] for e in merged),
            ["2026-10-22T10:00:00Z", "2026-10-22T18:00:00Z"],
        )


class StatsTests(unittest.TestCase):
    def test_daily_dikelompokkan_per_hari_wita(self):
        stats = fleet_monitor._history_stats([
            {"severity": "HIGH", "agent": "a", "path": "/x",
             "ts": "2026-10-22T17:30:00Z"},
            {"severity": "INFO", "agent": "a", "path": "/y",
             "ts": "2026-10-23T01:00:00Z"},
        ])
        self.assertEqual(stats["daily"], [{"date": "2026-10-23", "count": 2}])

    def test_merge_stats_menjumlahkan_sumber(self):
        a = fleet_monitor._history_stats([
            {"severity": "CRITICAL", "agent": "a", "path": "/x",
             "ts": "2026-10-22T10:00:00Z"},
        ])
        b = {
            "severity": {"CRITICAL": 2, "HIGH": 1, "MEDIUM": 0,
                         "UNVERIFIED": 0, "INFO": 3},
            "daily": [{"date": "2026-10-22", "count": 6}],
            "top_agents": [{"key": "b", "count": 6}],
            "top_paths": [{"key": "/z", "count": 6}],
        }
        merged = fleet_monitor._merge_stats(a, b)
        self.assertEqual(merged["severity"]["CRITICAL"], 3)
        self.assertEqual(merged["severity"]["INFO"], 3)
        self.assertEqual(merged["daily"], [{"date": "2026-10-22", "count": 7}])


class IndexerQueryTests(unittest.TestCase):
    def test_search_body_memfilter_severity_agent_dan_q(self):
        body = fleet_monitor._indexer_search_body(
            "2026-10-01T00:00:00Z", "2026-10-23T00:00:00Z", 1000,
            ["CRITICAL", "HIGH"], "003", ["bali-handmade"],
        )
        filters = body["query"]["bool"]["filter"]
        self.assertEqual(filters[0]["range"]["@timestamp"]["gte"],
                         "2026-10-01T00:00:00Z")
        self.assertEqual(filters[1], {"term": {"agent.id": "003"}})
        wildcard = filters[2]["bool"]["should"][0]["wildcard"]
        self.assertEqual(wildcard["syscheck.path"]["value"], "*bali-handmade*")
        severity = body["query"]["bool"]["must"][0]["bool"]["should"]
        self.assertEqual(len(severity), 2)
        self.assertIn({"range": {"rule.level": {"gte": 12}}}, severity)
        self.assertIn({"range": {"rule.level": {"gte": 7, "lt": 12}}}, severity)

    def test_search_body_severity_tak_dikenal_match_none(self):
        body = fleet_monitor._indexer_search_body(
            None, None, 10, ["UNVERIFIED"], None, None
        )
        self.assertEqual(body["query"]["bool"]["must"][0], {"match_none": {}})

    def test_stats_body_timezone_wita(self):
        body = fleet_monitor._indexer_stats_body(None, None)
        self.assertEqual(
            body["aggs"]["daily"]["date_histogram"]["time_zone"], "+08:00"
        )
        self.assertNotIn("severity", body["query"]["bool"].get("must", []))


class HistoryEndpointTests(_ApiTestCase):
    def setUp(self):
        _clear_events()

    def test_endpoint_history_kembalikan_event_dan_stats(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        payload = {
            "agent": "agent-009", "agent_id": "009",
            "path": "/home/user/Downloads/eicar.com", "hash": "a" * 64,
            "severity": "CRITICAL",
            "ts": datetime.now(fleet_monitor.WITA).isoformat(),
        }
        self.request("POST", "/webhook-log", payload, tok)

        status, _, body = self.request("GET", "/api/events/history?source=soar&limit=10", token=tok)

        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["events"][0]["path"], payload["path"])
        self.assertEqual(body["stats"]["severity"]["CRITICAL"], 1)
        self.assertEqual(body["sources"]["wazuh"], 0)

    def test_endpoint_history_filter_since_dan_severity(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        now = datetime.now(fleet_monitor.WITA)
        self.request("POST", "/webhook-log", {
            "agent_id": "009", "path": "/old", "severity": "HIGH",
            "ts": (now - timedelta(days=40)).isoformat(),
        }, tok)
        self.request("POST", "/webhook-log", {
            "agent_id": "009", "path": "/new", "severity": "CRITICAL",
            "ts": now.isoformat(),
        }, tok)

        status, _, body = self.request(
            "GET", "/api/events/history?since=" + (now - timedelta(days=1)).isoformat(), token=tok
        )
        self.assertEqual(status, 200)
        self.assertEqual([e["path"] for e in body["events"]], ["/new"])

        _, _, body = self.request("GET", "/api/events/history?severity=CRITICAL", token=tok)
        self.assertEqual([e["path"] for e in body["events"]], ["/new"])

    def test_endpoint_degradasi_tanpa_indexer(self):
        status, _, body = self.request(
            "GET", "/api/events/history", token=fleet_monitor.FLEET_COMMAND_TOKEN
        )
        self.assertEqual(status, 200)
        self.assertIsNone(body["indexer_ok"])

    def test_fim_metadata_persistence(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        payload = {
            "agent_id": "003",
            "path": "/home/e2e/Downloads/test.bin",
            "hash": "8a3e295960e50827749561909e0072273cbbfc995510ef7852f3e632ff2d19df",
            "severity": "HIGH",
            "status": "modified",
            "size": "2048",
            "perm": "rw-r--r--",
            "uname": "e2e",
            "uid": "1000",
            "gname": "e2e",
            "gid": "1000",
            "mtime": "2026-10-22T20:49:03Z",
            "inode": "142857",
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        }
        status, _, _ = self.request("POST", "/webhook-log", payload, tok)
        self.assertEqual(status, 200)

        status, _, body = self.request("GET", "/api/events/history?limit=10", token=tok)
        self.assertEqual(status, 200)
        matching = [e for e in body["events"] if e.get("path") == "/home/e2e/Downloads/test.bin"]
        self.assertTrue(len(matching) > 0)
        ev = matching[0]
        self.assertEqual(ev.get("size"), "2048")
        self.assertEqual(ev.get("perm"), "rw-r--r--")
        self.assertEqual(ev.get("uname"), "e2e")
        self.assertEqual(ev.get("uid"), "1000")
        self.assertEqual(ev.get("gname"), "e2e")
        self.assertEqual(ev.get("gid"), "1000")
        self.assertEqual(ev.get("inode"), "142857")
        self.assertEqual(ev.get("md5"), "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(ev.get("sha1"), "da39a3ee5e6b4b0d3255bfef95601890afd80709")

    def test_fleet_stats_events_total_24h(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        now = datetime.now(timezone.utc)
        old_ts = (now - timedelta(days=3)).isoformat().replace("+00:00", "Z")
        recent_ts = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")

        old_ev = {
            "agent_id": "003",
            "path": "/opt/old-malware.bin",
            "hash": "1111111111111111111111111111111111111111111111111111111111111111",
            "severity": "HIGH",
            "ts": old_ts,
            "status": "alerted",
        }
        status, _, _ = self.request("POST", "/webhook-log", old_ev, tok)
        self.assertEqual(status, 200)

        recent_ev = {
            "agent_id": "003",
            "path": "/opt/recent-eicar.com",
            "hash": "2222222222222222222222222222222222222222222222222222222222222222",
            "severity": "CRITICAL",
            "ts": recent_ts,
            "status": "alerted",
        }
        status, _, _ = self.request("POST", "/webhook-log", recent_ev, tok)
        self.assertEqual(status, 200)

        # Tanpa token harus ditolak 401
        st_unauth, _, _ = self.request("GET", "/api/fleet")
        self.assertEqual(st_unauth, 401)

        status, _, body = self.request("GET", "/api/fleet", token=tok)
        self.assertEqual(status, 200)
        stats = body.get("stats", {})
        self.assertIn("events_total", stats)
        self.assertIn("events_all_time", stats)
        self.assertGreaterEqual(stats["events_all_time"], 2)
        self.assertEqual(stats["severity"]["CRITICAL"], 1)


class AgentInvestigationApiTests(_ApiTestCase):
    def test_save_list_filter_and_delete_investigation(self):
        # 1. Tanpa auth harus ditolak (401)
        st, _, _ = self.request("GET", "/api/investigations")
        self.assertEqual(st, 401)

        # 2. API Key read:intel tidak boleh POST /api/investigations dan tidak boleh akses runtime-config
        ro_key = fleet_monitor._api_key_create("ro-test", ["read:intel"])
        st_ro_post, _, _ = self.request(
            "POST",
            "/api/investigations",
            {"title": "T", "summary": "S"},
            token=ro_key["token"],
        )
        self.assertEqual(st_ro_post, 401)
        st_ro_rt, _, _ = self.request("GET", "/api/settings/runtime-config", token=ro_key["token"])
        self.assertEqual(st_ro_rt, 401)

        # 3. Buat API Key dengan scope read:intel + write:investigations untuk agy
        key = fleet_monitor._api_key_create("agy-mcp-test", ["read:intel", "write:investigations"])
        api_token = key["token"]

        # 4. Simpan investigasi via API Key
        st, _, body = self.request(
            "POST",
            "/api/investigations",
            {
                "title": "Investigasi E2E Agen agy",
                "summary": "Ditemukan eksekusi PowerShell mencurigakan di agent 001",
                "analysis": "Korelasi log menunjukkan anomali parent process.",
                "verdict": "SUSPICIOUS",
                "severity": "HIGH",
                "agent_source": "agy",
                "model": "gemini-4-hydrogen",
                "mitre_techniques": ["T1059.001"],
                "target_agent_ids": ["001"],
            },
            token=api_token,
        )
        self.assertEqual(st, 201)
        inv = body["investigation"]
        self.assertEqual(inv["agent_source"], "agy")
        self.assertEqual(inv["model"], "gemini-4-hydrogen")
        self.assertEqual(inv["created_by"], "api_key:agy-mcp-test")

        # 5. List & filter via API Key
        st, _, listed = self.request("GET", "/api/investigations?verdict=SUSPICIOUS", token=api_token)
        self.assertEqual(st, 200)
        self.assertGreaterEqual(listed["total"], 1)
        self.assertEqual(listed["investigations"][0]["id"], inv["id"])

        # 6. Delete harus pakai FLEET_COMMAND_TOKEN
        st_unauth, _, _ = self.request(
            "POST", "/api/investigations/delete", {"id": inv["id"]}, token=api_token
        )
        self.assertEqual(st_unauth, 401)

        st_del, _, del_body = self.request(
            "POST",
            "/api/investigations/delete",
            {"id": inv["id"]},
            token=fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(st_del, 200)
        self.assertTrue(del_body["deleted"])

    def test_investigation_created_by_cannot_be_spoofed_by_api_key(self):
        key = fleet_monitor._api_key_create("real-agent-key", ["read:intel", "write:investigations"])
        st, _, body = self.request(
            "POST",
            "/api/investigations",
            {
                "title": "Spoof attempt",
                "summary": "Payload mencoba menimpa created_by",
                "created_by": "admin@spoofed.local",
            },
            token=key["token"],
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["investigation"]["created_by"], "api_key:real-agent-key")


class SecurityHardeningTests(_ApiTestCase):
    def test_protected_path_and_domain_rejected(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        st1, _, _ = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "quarantine", "target": "/etc/passwd"},
            tok,
        )
        self.assertEqual(st1, 400)
        st2, _, _ = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "sinkhole", "target": "api.telegram.org"},
            tok,
        )
        self.assertEqual(st2, 400)
        st3, _, _ = self.request(
            "POST",
            "/api/commands",
            {"agent_id": "009", "action": "unsinkhole", "target": "evil.example.com"},
            tok,
        )
        self.assertEqual(st3, 200)

    def test_ssrf_and_stored_key_exfiltration_blocked(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        # SSRF ke loopback harus gagal
        st, _, body = self.request(
            "POST",
            "/api/settings/ai/models",
            {"provider": "custom", "base_url": "http://127.0.0.1:8080/api"},
            tok,
        )
        self.assertEqual(st, 200)
        self.assertFalse(body["success"])
        # Exfiltrasi stored key provider google ke host penyerang harus ditolak
        st2, _, body2 = self.request(
            "POST",
            "/api/settings/ai/models",
            {"provider": "openai", "slot": "primary", "base_url": "https://attacker.example/v1"},
            tok,
        )
        self.assertEqual(st2, 200)
        self.assertFalse(body2["success"])

    def test_host_header_injection_sanitized_in_installer(self):
        req = Request(
            f"{self.base_url}/api/enroll/script/linux",
            headers={"X-Forwarded-Host": 'evil.com"; id; echo "'},
            method="GET",
        )
        with urlopen(req, timeout=2) as resp:
            script = resp.read().decode("utf-8")
        self.assertNotIn("evil.com", script)
        self.assertNotIn("; id;", script)

    def test_enrollment_onetime_poll_token_pickup(self):
        st, _, created = self.request(
            "POST",
            "/api/enroll/request",
            {"hostname": "host-sec-1", "os": "linux", "arch": "x86_64"},
        )
        self.assertEqual(st, 201)
        req_id = created["request_id"]
        claim_secret = created["claim_secret"]
        # Status tanpa claim_secret ditolak 403
        st_bad, _, _ = self.request("GET", f"/api/enroll/status?request_id={req_id}")
        self.assertEqual(st_bad, 403)
        # Approve oleh admin
        st_app, _, _ = self.request(
            "POST",
            "/api/enroll/approve",
            {"request_id": req_id},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(st_app, 200)
        # Pickup pertama dapat poll_token
        st1, _, d1 = self.request(
            "GET", f"/api/enroll/status?request_id={req_id}&claim_secret={claim_secret}"
        )
        self.assertEqual(st1, 200)
        self.assertTrue(bool(d1.get("poll_token")))
        # Pickup kedua tidak lagi mengembalikan poll_token (one-time)
        st2, _, d2 = self.request(
            "GET", f"/api/enroll/status?request_id={req_id}&claim_secret={claim_secret}"
        )
        self.assertEqual(st2, 200)
        self.assertIsNone(d2.get("poll_token"))

    def test_enrollment_text_format_and_zero_python_installer(self):
        # 1. Script installer Linux/macOS tidak bergantung python3 & memakai relay HTTPS :443
        for target_os in ("linux", "macos"):
            with urlopen(f"{self.base_url}/api/enroll/script/{target_os}", timeout=2) as resp:
                script = resp.read().decode("utf-8")
            self.assertNotIn("python3", script)
            self.assertIn("/api/agent/webhook/alert", script)
            self.assertIn("/api/agent/webhook/phishing", script)
            self.assertNotIn(":5678", script)

        with urlopen(f"{self.base_url}/api/enroll/script/windows", timeout=2) as resp:
            win_script = resp.read().decode("utf-8")
        self.assertIn("WindowsBuiltInRole]::Administrator", win_script)
        self.assertIn("/api/agent/webhook/alert", win_script)
        self.assertNotIn(":5678", win_script)

        with urlopen(f"{self.base_url}/api/enroll/script/windows?action=update", timeout=2) as resp:
            win_upd = resp.read().decode("utf-8")
        self.assertIn("if (-not (Test-Path $TokenFile))", win_upd)
        self.assertIn("SOAR_FLEET_POLL_TOKEN_FILE", win_upd)

    def test_webhook_relay_and_log_preserve_process_chain_forensics(self):
        agent_tok = fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"]
        cmd_line = r'C:\Users\Ravi\AppData\Local\Programs\Python\Python312\python.exe evil.py'
        parent_img = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        parent_cmd = 'powershell.exe -NoP -W Hidden -File run.ps1'

        relay_payload = {
            "agent_id": "009",
            "agent_name": "nixbox",
            "rule": {"id": "110003", "level": 12, "description": "chain"},
            "data": {
                "win": {
                    "eventdata": {
                        "image": r"C:\Users\Ravi\AppData\Local\Programs\Python\Python312\python.exe",
                        "commandLine": cmd_line,
                        "parentImage": parent_img,
                        "parentCommandLine": parent_cmd,
                    }
                }
            },
        }
        # Relay expects an upstream orchestrator; point to non-listening port so it returns 502 after caching
        orig_base = getattr(fleet_monitor, "SOAR_FLOW_BASE_URL", None)
        orig_n8n = getattr(fleet_monitor, "N8N_WEBHOOK_BASE", None)
        fleet_monitor.SOAR_FLOW_BASE_URL = "http://127.0.0.1:1"
        fleet_monitor.N8N_WEBHOOK_BASE = "http://127.0.0.1:1"
        try:
            st_relay, _, _ = self.request("POST", "/api/agent/webhook/alert", relay_payload, agent_tok)
            self.assertEqual(st_relay, 502)
        finally:
            if orig_base is None:
                fleet_monitor.__dict__.pop("SOAR_FLOW_BASE_URL", None)
            else:
                fleet_monitor.SOAR_FLOW_BASE_URL = orig_base
            if orig_n8n is None:
                fleet_monitor.__dict__.pop("N8N_WEBHOOK_BASE", None)
            else:
                fleet_monitor.N8N_WEBHOOK_BASE = orig_n8n

        # Simulate orchestrator posting /webhook-log without full chain object
        st_log, _, _ = self.request(
            "POST",
            "/webhook-log",
            {
                "agent_id": "009",
                "agent": "nixbox",
                "path": r"C:\Users\Ravi\AppData\Local\Programs\Python\Python312\python.exe",
                "severity": "CRITICAL",
                "status": "pending-hitl",
                "rule_id": "110003",
                "rule_level": 12,
                "rule_desc": "chain",
            },
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(st_log, 200)
        st_hist, _, hist = self.request(
            "GET",
            "/api/events/history?agent_id=009&limit=5",
            token=fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(st_hist, 200)
        ev = next(e for e in hist["events"] if e.get("rule_id") == "110003")
        self.assertEqual(ev.get("command_line"), cmd_line)
        self.assertEqual(ev.get("parent_image"), parent_img)
        self.assertEqual(ev.get("parent_command_line"), parent_cmd)

        # 2. format=text pada enroll/request dan enroll/status
        req = Request(
            f"{self.base_url}/api/enroll/request?format=text",
            data=json.dumps({"hostname": "host-nopi-1", "os": "linux", "arch": "x86_64"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req, timeout=2) as resp:
            self.assertEqual(resp.status, 201)
            kv_text = resp.read().decode("utf-8")
        kv = dict(line.split("=", 1) for line in kv_text.strip().splitlines() if "=" in line)
        self.assertTrue(kv.get("request_id"))
        self.assertTrue(kv.get("claim_secret"))
        self.assertEqual(kv.get("status"), "pending")

        st_app, _, _ = self.request(
            "POST",
            "/api/enroll/approve",
            {"request_id": kv["request_id"]},
            fleet_monitor.FLEET_COMMAND_TOKEN,
        )
        self.assertEqual(st_app, 200)

        with urlopen(
            f"{self.base_url}/api/enroll/status?request_id={kv['request_id']}&claim_secret={kv['claim_secret']}&format=text",
            timeout=2,
        ) as resp:
            st_kv_text = resp.read().decode("utf-8")
        st_kv = dict(line.split("=", 1) for line in st_kv_text.strip().splitlines() if "=" in line)
        self.assertEqual(st_kv.get("status"), "approved")
        self.assertTrue(st_kv.get("agent_id"))
        self.assertTrue(st_kv.get("poll_token"))

    def test_enrollment_rate_limit_and_pending_cap(self):
        from fleet import http_routes

        def _req_with_cf(method, path, body=None, cf_ip=None):
            hdrs = {"Accept": "application/json"}
            data = None
            if body is not None:
                hdrs["Content-Type"] = "application/json"
                data = json.dumps(body).encode()
            if cf_ip:
                hdrs["CF-Connecting-IP"] = cf_ip
            req = Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
            try:
                with urlopen(req, timeout=2) as resp:
                    return resp.status, json.loads(resp.read())
            except HTTPError as err:
                raw = err.read()
                err.close()
                return err.code, json.loads(raw)

        old_req_limit = os.environ.get("ENROLL_RATE_LIMIT_MAX")
        old_status_limit = os.environ.get("ENROLL_STATUS_FAIL_RATE_LIMIT")
        old_max_pending = os.environ.get("ENROLL_MAX_PENDING")
        created_ids = []
        try:
            http_routes._ENROLL_REQUEST_LIMITER.clear()
            http_routes._ENROLL_STATUS_FAIL_LIMITER.clear()
            os.environ["ENROLL_RATE_LIMIT_MAX"] = "2"
            os.environ["ENROLL_STATUS_FAIL_RATE_LIMIT"] = "2"
            os.environ["ENROLL_MAX_PENDING"] = "50"

            # 1. Rate limit per CF-Connecting-IP pada POST /api/enroll/request
            st1, d1 = _req_with_cf("POST", "/api/enroll/request", {"hostname": "rl-a1"}, "198.51.100.10")
            st2, d2 = _req_with_cf("POST", "/api/enroll/request", {"hostname": "rl-a2"}, "198.51.100.10")
            st3, d3 = _req_with_cf("POST", "/api/enroll/request", {"hostname": "rl-a3"}, "198.51.100.10")
            self.assertEqual(st1, 201)
            self.assertEqual(st2, 201)
            self.assertEqual(st3, 429)
            self.assertIn("Terlalu banyak", d3.get("error", ""))
            created_ids.extend([d1["request_id"], d2["request_id"]])

            # IP berbeda tetap diizinkan
            st_other, d_other = _req_with_cf(
                "POST", "/api/enroll/request", {"hostname": "rl-b1"}, "198.51.100.11"
            )
            self.assertEqual(st_other, 201)
            created_ids.append(d_other["request_id"])

            # 2. Polling status 200 OK berulang tidak ter-throttle, tetapi gagal 403/404 berulang kena 429
            for _ in range(4):
                ok_st, _ = _req_with_cf(
                    "GET",
                    f"/api/enroll/status?request_id={d1['request_id']}&claim_secret={d1['claim_secret']}",
                    cf_ip="198.51.100.10",
                )
                self.assertEqual(ok_st, 200)

            bad1, _ = _req_with_cf(
                "GET", f"/api/enroll/status?request_id={d1['request_id']}&claim_secret=salah", cf_ip="198.51.100.10"
            )
            bad2, _ = _req_with_cf(
                "GET", f"/api/enroll/status?request_id={d1['request_id']}&claim_secret=salah", cf_ip="198.51.100.10"
            )
            bad3, _ = _req_with_cf(
                "GET", f"/api/enroll/status?request_id={d1['request_id']}&claim_secret=salah", cf_ip="198.51.100.10"
            )
            self.assertEqual(bad1, 403)
            self.assertEqual(bad2, 403)
            self.assertEqual(bad3, 429)

            # 3. Pending cap ENROLL_MAX_PENDING mengembalikan 429 walau dari IP baru
            cur_pending = len(fleet_monitor._enroll_requests_list(status_filter="pending"))
            os.environ["ENROLL_MAX_PENDING"] = str(cur_pending)
            st_cap, d_cap = _req_with_cf(
                "POST", "/api/enroll/request", {"hostname": "rl-cap"}, "198.51.100.12"
            )
            self.assertEqual(st_cap, 429)
            self.assertIn("penuh", d_cap.get("error", ""))
        finally:
            for rid in created_ids:
                try:
                    fleet_monitor._enroll_request_reject(rid, rejected_by="test_cleanup")
                except Exception:
                    pass
            http_routes._ENROLL_REQUEST_LIMITER.clear()
            http_routes._ENROLL_STATUS_FAIL_LIMITER.clear()
            for k, old in (
                ("ENROLL_RATE_LIMIT_MAX", old_req_limit),
                ("ENROLL_STATUS_FAIL_RATE_LIMIT", old_status_limit),
                ("ENROLL_MAX_PENDING", old_max_pending),
            ):
                if old is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old

    def test_agent_webhook_relay_auth_and_secret(self):
        from http.server import BaseHTTPRequestHandler

        captured = []

        class MockN8nHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                captured.append(
                    {
                        "path": self.path,
                        "secret": self.headers.get("X-SOAR-Webhook-Secret"),
                        "body": body,
                    }
                )
                out = json.dumps({"relayed": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        mock_srv = HTTPServer(("127.0.0.1", 0), MockN8nHandler)
        mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thread.start()
        orig_base = getattr(fleet_monitor, "N8N_WEBHOOK_BASE", None)
        orig_secret = os.environ.get("N8N_WEBHOOK_SECRET")
        try:
            fleet_monitor.N8N_WEBHOOK_BASE = f"http://127.0.0.1:{mock_srv.server_port}"
            os.environ["N8N_WEBHOOK_SECRET"] = "relay-test-secret"

            # Tanpa token ditolak 401
            st_unauth, _, _ = self.request(
                "POST",
                "/api/agent/webhook/alert",
                {"agent": {"id": "009", "name": "host-009"}, "data": {"path": "/tmp/a"}},
            )
            self.assertEqual(st_unauth, 401)

            # Dengan poll_token agent 009 sukses relay ke /webhook/wazuh-alert & /webhook/wazuh-phishing
            poll_tok = fleet_monitor.FLEET_AGENT_POLL_TOKENS["009"]
            st_ok, _, body_ok = self.request(
                "POST",
                "/api/agent/webhook/alert",
                {"agent": {"id": "009", "name": "host-009"}, "data": {"path": "/tmp/a"}},
                poll_tok,
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(body_ok, {"relayed": True})

            st_phish, _, _ = self.request(
                "POST",
                "/api/agent/webhook/phishing",
                {"agent": {"id": "009", "name": "host-009"}, "data": {"url": "http://bad.test"}},
                poll_tok,
            )
            self.assertEqual(st_phish, 200)
            self.assertEqual(len(captured), 2)
            self.assertEqual(captured[0]["path"], "/webhook/wazuh-alert")
            self.assertEqual(captured[0]["secret"], "relay-test-secret")
            self.assertEqual(captured[1]["path"], "/webhook/wazuh-phishing")
            self.assertEqual(captured[1]["secret"], "relay-test-secret")
        finally:
            if orig_base is None:
                if hasattr(fleet_monitor, "N8N_WEBHOOK_BASE"):
                    delattr(fleet_monitor, "N8N_WEBHOOK_BASE")
            else:
                fleet_monitor.N8N_WEBHOOK_BASE = orig_base
            if orig_secret is None:
                os.environ.pop("N8N_WEBHOOK_SECRET", None)
            else:
                os.environ["N8N_WEBHOOK_SECRET"] = orig_secret
            mock_srv.shutdown()
            mock_srv.server_close()


class ContainerStatsTests(unittest.TestCase):
    def setUp(self):
        self._orig = fleet_monitor.CONTAINER_STATS_FILE
        self.tmp = tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False)
        self.tmp.close()
        fleet_monitor.CONTAINER_STATS_FILE = self.tmp.name

    def tearDown(self):
        fleet_monitor.CONTAINER_STATS_FILE = self._orig
        try:
            os.unlink(self.tmp.name)
        except OSError:
            pass

    def test_reads_fresh_container_stats(self):
        now_iso = datetime.now(timezone.utc).isoformat()
        with open(self.tmp.name, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "updated_at": now_iso,
                    "containers": {
                        "fleet-monitor": {
                            "mem_used_mb": 42.34,
                            "mem_limit_mb": 512.0,
                            "mem_pct": 8.27,
                            "cpu_pct": 0.4,
                        }
                    },
                },
                f,
            )
        res = fleet_monitor._read_container_stats()
        self.assertIsNotNone(res)
        self.assertEqual(res["containers"]["fleet-monitor"]["mem_used_mb"], 42.3)
        self.assertEqual(res["containers"]["fleet-monitor"]["mem_limit_mb"], 512.0)
        self.assertEqual(res["containers"]["fleet-monitor"]["mem_pct"], 8.3)

    def test_rejects_stale_or_invalid_container_stats(self):
        stale_iso = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
        with open(self.tmp.name, "w", encoding="utf-8") as f:
            json.dump({"updated_at": stale_iso, "containers": {"n8n": {"mem_used_mb": 100}}}, f)
        self.assertIsNone(fleet_monitor._read_container_stats())

        with open(self.tmp.name, "w", encoding="utf-8") as f:
            f.write("{not-json")
        self.assertIsNone(fleet_monitor._read_container_stats())


class WazuhCutoverTahap3Tests(_ApiTestCase):
    def setUp(self):
        _clear_events()

    def test_wazuh_enabled_false_skips_wazuh_api_and_exposes_flag(self):
        orig = os.environ.get("WAZUH_ENABLED")
        try:
            os.environ["WAZUH_ENABLED"] = "false"
            with unittest.mock.patch.object(
                fleet_monitor, "_fetch_wazuh_once", side_effect=AssertionError("harus tidak dipanggil")
            ):
                agents = fleet_monitor.fetch_wazuh_agents(fleet_monitor._cfg())
                self.assertEqual(agents, [])
                fleet = fleet_monitor.build_fleet(fleet_monitor._cfg())
                self.assertFalse(fleet["health"]["wazuh_enabled"])
                self.assertFalse(fleet["health"]["wazuh_api"])
        finally:
            if orig is None:
                os.environ.pop("WAZUH_ENABLED", None)
            else:
                os.environ["WAZUH_ENABLED"] = orig

    def test_merge_history_deduplicates_synced_hashless_event_by_id(self):
        soar_rows = [{"id": "evt-chain-1", "agent_id": "004", "path": "-", "hash": "", "ts": "2026-12-03T01:00:00Z"}]
        wazuh_rows = [{"id": "evt-chain-1", "agent_id": "004", "path": "-", "hash": "", "ts": "2026-12-03T01:00:00Z"}]
        merged = fleet_monitor._merge_history(soar_rows, wazuh_rows, dedup=True)
        self.assertEqual(len(merged), 1)

    def test_event_to_indexer_doc_does_not_false_match_mitre_inside_words(self):
        doc = fleet_monitor._event_to_indexer_doc(
            {
                "id": "x1",
                "rule_desc": "Connection on PORT8080 TEST1234 ALERT9999",
                "ai": "Artifact CAT4444 normal",
            }
        )
        self.assertEqual(doc["rule"]["mitre"]["id"], [])

    def test_event_to_indexer_doc_and_map_preserve_process_chain_forensics(self):
        doc = fleet_monitor._event_to_indexer_doc(
            {
                "id": "chain-doc-1",
                "ts": "2026-12-16T08:00:00Z",
                "agent": "BALI-HANDMADE",
                "agent_id": "016",
                "path": r"C:\Windows\System32\powershell.exe",
                "severity": "HIGH",
                "status": "pending-hitl",
                "rule_id": "110002",
                "rule_desc": "Encoded PowerShell",
                "command_line": "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                "parent_image": r"C:\Windows\System32\cmd.exe",
                "parent_command_line": "cmd.exe /c dropper.bat",
            }
        )
        evdata = doc["data"]["win"]["eventdata"]
        self.assertEqual(evdata["commandLine"], "powershell.exe -EncodedCommand ZQBjAGgAbwA=")
        self.assertEqual(evdata["parentImage"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(evdata["parentCommandLine"], "cmd.exe /c dropper.bat")

        mapped = fleet_monitor._indexer_map({"_id": "chain-doc-1", "_source": doc})
        self.assertEqual(mapped["command_line"], "powershell.exe -EncodedCommand ZQBjAGgAbwA=")
        self.assertEqual(mapped["parent_image"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(mapped["parent_command_line"], "cmd.exe /c dropper.bat")

    def test_mirrored_stats_dedup_prevents_double_counting(self):
        orig_url = fleet_monitor.INDEXER_URL
        orig_pass = fleet_monitor.INDEXER_PASS
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        now_iso = datetime.now(fleet_monitor.WITA).isoformat()
        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "pc-kasir",
                "agent_id": "004",
                "path": r"C:\Temp\drop.exe",
                "hash": "a" * 64,
                "severity": "CRITICAL",
                "rule_id": "100004",
                "rule_level": 12,
                "ts": now_iso,
            },
            tok,
        )
        try:
            fleet_monitor.INDEXER_PASS = "dummy"
            mirrored_hit = {
                "_id": "m1",
                "_source": {
                    "@timestamp": now_iso,
                    "rule": {"id": "100004", "level": 12, "description": "mirror"},
                    "agent": {"id": "004", "name": "pc-kasir"},
                    "syscheck": {"path": r"C:\Temp\drop.exe", "sha256_after": "a" * 64},
                },
            }
            fake_stats = {
                "severity": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "UNVERIFIED": 0, "INFO": 0},
                "daily": [{"date": now_iso[:10], "count": 1}],
                "top_agents": [{"key": "pc-kasir", "count": 1}],
                "top_paths": [{"key": r"C:\Temp\drop.exe", "count": 1}],
            }
            with unittest.mock.patch.object(
                fleet_monitor, "_indexer_stats", return_value=(fake_stats, True)
            ), unittest.mock.patch.object(
                fleet_monitor, "_indexer_search_full", return_value=([mirrored_hit], True, 1)
            ):
                hist = fleet_monitor.build_event_history(source="all", dedup=True)
            self.assertEqual(hist["total"], 1)
            self.assertEqual(hist["stats"]["severity"]["CRITICAL"], 1)
        finally:
            fleet_monitor.INDEXER_URL = orig_url
            fleet_monitor.INDEXER_PASS = orig_pass

    def test_mitre_hits_endpoint_auth_and_sqlite_fallback(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        st_unauth, _, _ = self.request("GET", "/api/mitre/hits")
        self.assertEqual(st_unauth, 401)

        self.request(
            "POST",
            "/webhook-log",
            {
                "agent": "pc-kasir",
                "agent_id": "004",
                "path": r"C:\Windows\System32\vssadmin.exe",
                "severity": "CRITICAL",
                "rule_id": "110039",
                "rule_level": 12,
                "rule_desc": "Ransomware T1490 vssadmin delete shadows",
                "ts": datetime.now(fleet_monitor.WITA).isoformat(),
            },
            tok,
        )
        status, _, body = self.request("GET", "/api/mitre/hits", token=tok)
        self.assertEqual(status, 200)
        self.assertEqual(body["total_events"], 1)
        self.assertEqual(body["techniques"][0]["technique_id"], "T1490")

    def test_resolve_orchestrator_health_cfg_precedence(self):
        url, engine = fleet_monitor._resolve_orchestrator_health_cfg({})
        self.assertEqual(url, "http://127.0.0.1:5678/healthz")
        self.assertEqual(engine, "n8n")

        url2, engine2 = fleet_monitor._resolve_orchestrator_health_cfg(
            {"SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700/"}
        )
        self.assertEqual(url2, "http://127.0.0.1:7700/healthz")
        self.assertEqual(engine2, "soar-flow")

        url3, engine3 = fleet_monitor._resolve_orchestrator_health_cfg(
            {
                "ORCHESTRATOR_HEALTH_URL": "http://127.0.0.1:17700/healthz",
                "ORCHESTRATOR_ENGINE": "soar-flow",
                "N8N_HEALTH_URL": "http://127.0.0.1:5678/healthz",
            }
        )
        self.assertEqual(url3, "http://127.0.0.1:17700/healthz")
        self.assertEqual(engine3, "soar-flow")

        url4, engine4 = fleet_monitor._resolve_orchestrator_health_cfg(
            {"ORCHESTRATOR_HEALTH_URL": "http://127.0.0.1:7700/healthz"}
        )
        self.assertEqual(url4, "http://127.0.0.1:7700/healthz")
        self.assertEqual(engine4, "n8n")

        url5, engine5 = fleet_monitor._resolve_orchestrator_health_cfg(
            {
                "ORCHESTRATOR_ENGINE": "n8n",
                "SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700/",
                "N8N_HEALTH_URL": "http://127.0.0.1:5678/healthz",
            }
        )
        self.assertEqual(url5, "http://127.0.0.1:5678/healthz")
        self.assertEqual(engine5, "n8n")

    def test_agent_webhook_relay_routes_soar_flow_and_falls_back_to_n8n(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        real_urlopen = urlopen
        captured = []

        class _FakeResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"message":"Workflow was started"}'

        def fake_urlopen(req, *args, **kwargs):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.startswith(self.base_url):
                return real_urlopen(req, *args, **kwargs)
            captured.append((url, dict(req.header_items())))
            return _FakeResp()

        with unittest.mock.patch.dict(
            os.environ,
            {
                "SOAR_FLOW_BASE_URL": "http://127.0.0.1:7700/",
                "N8N_WEBHOOK_BASE": "http://127.0.0.1:5678",
                "SOAR_WEBHOOK_SECRET": "soar-sec",
                "N8N_WEBHOOK_SECRET": "n8n-sec",
            },
            clear=False,
        ), unittest.mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            st, _, body = self.request(
                "POST",
                "/api/agent/webhook/alert",
                {"agent": {"id": "009"}, "rule": {"id": "100004"}},
                tok,
            )
        self.assertEqual(st, 200)
        self.assertEqual(body["message"], "Workflow was started")
        self.assertEqual(captured[-1][0], "http://127.0.0.1:7700/webhook/wazuh-alert")
        hdrs = {k.lower(): v for k, v in captured[-1][1].items()}
        self.assertEqual(hdrs.get("x-soar-webhook-secret"), "soar-sec")

        with unittest.mock.patch.dict(
            os.environ,
            {
                "SOAR_FLOW_BASE_URL": "",
                "N8N_WEBHOOK_BASE": "http://127.0.0.1:5678/",
                "SOAR_WEBHOOK_SECRET": "soar-sec-left-in-env",
                "N8N_WEBHOOK_SECRET": "n8n-sec",
            },
            clear=False,
        ), unittest.mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            st2, _, _ = self.request(
                "POST",
                "/api/agent/webhook/phishing",
                {"agent": {"id": "009"}, "data": {"url": "https://evil.invalid"}},
                tok,
            )
        self.assertEqual(st2, 200)
        self.assertEqual(captured[-1][0], "http://127.0.0.1:5678/webhook/wazuh-phishing")
        hdrs2 = {k.lower(): v for k, v in captured[-1][1].items()}
        self.assertEqual(hdrs2.get("x-soar-webhook-secret"), "n8n-sec")

    def test_post_seen_peek_does_not_mutate_until_commit(self):
        tok = fleet_monitor.FLEET_COMMAND_TOKEN
        fleet_monitor.SEEN.clear()
        st1, _, b1 = self.request(
            "POST",
            "/api/seen",
            {"key": "proaktif|https://example.invalid/a", "window_secs": 3600, "peek": True},
            tok,
        )
        self.assertEqual(st1, 200)
        self.assertFalse(b1["duplicate"])
        st2, _, b2 = self.request(
            "POST",
            "/api/seen",
            {"key": "proaktif|https://example.invalid/a", "window_secs": 3600, "peek": True},
            tok,
        )
        self.assertEqual(st2, 200)
        self.assertFalse(b2["duplicate"])
        st3, _, b3 = self.request(
            "POST",
            "/api/seen",
            {"key": "proaktif|https://example.invalid/a", "window_secs": 3600},
            tok,
        )
        self.assertEqual(st3, 200)
        self.assertFalse(b3["duplicate"])
        st4, _, b4 = self.request(
            "POST",
            "/api/seen",
            {"key": "proaktif|https://example.invalid/a", "window_secs": 3600, "peek": True},
            tok,
        )
        self.assertEqual(st4, 200)
        self.assertTrue(b4["duplicate"])

    def test_main_starts_indexer_worker_when_sync_enabled(self):
        fake_server = unittest.mock.MagicMock()
        with (
            unittest.mock.patch.object(fleet_monitor, "_validate_runtime_secrets"),
            unittest.mock.patch.object(fleet_monitor, "_load_state"),
            unittest.mock.patch.object(fleet_monitor, "_vt_cache_load"),
            unittest.mock.patch.object(fleet_monitor, "_event_store_init"),
            unittest.mock.patch.object(fleet_monitor, "_event_store_prune"),
            unittest.mock.patch.object(fleet_monitor, "_soar_indexer_sync_enabled", return_value=True),
            unittest.mock.patch.object(fleet_monitor, "_start_indexer_worker") as mock_worker,
            unittest.mock.patch.object(fleet_monitor, "ThreadingHTTPServer", return_value=fake_server),
        ):
            fleet_monitor.main()
        mock_worker.assert_called_once()
        fake_server.serve_forever.assert_called_once()

    def test_indexer_search_after_pagination_above_1000(self):
        from fleet import indexer as fleet_indexer

        total_docs = 25
        docs = [
            {
                "_id": f"doc-{i}",
                "_source": {
                    "@timestamp": f"2026-12-01T00:{59 - i:02d}:00Z",
                    "rule": {"id": "100001", "level": 7, "description": f"alert {i}"},
                    "agent": {"id": "003", "name": "linux-host"},
                    "data": {"path": f"/tmp/f-{i}"},
                },
                "sort": [1796083200000 - i * 1000, total_docs - i],
            }
            for i in range(total_docs)
        ]

        seen_bodies = []

        def fake_post(body):
            seen_bodies.append(body)
            sz = body["size"]
            cursor = body.get("search_after")
            if cursor is None:
                start = 0
            else:
                start = next(
                    (idx + 1 for idx, d in enumerate(docs) if d["sort"] == cursor),
                    len(docs),
                )
            return {
                "hits": {
                    "total": {"value": total_docs},
                    "hits": docs[start : start + sz],
                }
            }

        # Batch size cap=10, request size=22 -> 3 batches (10 + 10 + 2) via search_after
        hits, ok, matched = fleet_indexer.indexer_search_full(
            fake_post,
            search_max=10,
            since="2026-11-30T00:00:00Z",
            until="2026-12-02T00:00:00Z",
            size=22,
        )
        self.assertTrue(ok)
        self.assertEqual(matched, 25)
        self.assertEqual(len(hits), 22)
        self.assertEqual(len(seen_bodies), 3)
        self.assertNotIn("search_after", seen_bodies[0])
        self.assertEqual(seen_bodies[1]["search_after"], docs[9]["sort"])
        self.assertEqual(seen_bodies[2]["search_after"], docs[19]["sort"])


if __name__ == "__main__":
    unittest.main()
