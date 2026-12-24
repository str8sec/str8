#!/usr/bin/env python3
"""Test benchmark-soar.py terhadap server webhook + /api/events tiruan."""

import contextlib
import importlib.util
import io
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "benchmark_soar", Path(__file__).with_name("benchmark-soar.py")
)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class FakeStack(BaseHTTPRequestHandler):
    """Meniru soar-flow: webhook langsung ACK, verdict muncul di /api/events."""

    events: list = []
    alerts: list = []
    severity_for = staticmethod(lambda alert: "MEDIUM")
    events_status = 200

    def log_message(self, *args):
        pass

    def _reply(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        alert = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cls = type(self)
        cls.alerts.append(alert)
        severity = cls.severity_for(alert)
        if severity is not None:
            cls.events.append(
                {
                    "path": alert["syscheck"]["path"],
                    "hash": alert["syscheck"]["sha256_after"],
                    "severity": severity,
                }
            )
        self._reply(200, {"message": "Workflow was started"})

    def do_GET(self):
        self._reply(self.events_status, {"events": self.events})


class BenchmarkSoarTest(unittest.TestCase):
    def setUp(self):
        self.stack = type("Stack", (FakeStack,), {"events": [], "alerts": []})
        server = ThreadingHTTPServer(("127.0.0.1", 0), self.stack)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        patcher = mock.patch.multiple(
            bench,
            N8N_WEBHOOK_MALWARE=f"{base}/webhook",
            FLEET_EVENTS_URL=f"{base}/api/events",
            VT_FREE_INTERVAL_SECS=0,
            EVENT_POLL_SECS=0.01,
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def quiet(self, fn, *args, **kwargs):
        with contextlib.redirect_stderr(io.StringIO()):
            return fn(*args, **kwargs)

    def test_rejected_token_aborts_instead_of_reporting_missed_malware(self):
        self.stack.events_status = 401
        with self.assertRaisesRegex(SystemExit, "401"):
            bench.require_events_api()

    def test_fn_rate_counts_only_known_malware_that_got_a_harmless_verdict(self):
        missed, caught = "a" * 64, "b" * 64
        verdicts = {missed: "INFO", caught: "CRITICAL"}
        self.stack.severity_for = staticmethod(
            lambda a: verdicts.get(a["syscheck"]["sha256_after"], "MEDIUM")
        )
        with tempfile.NamedTemporaryFile("w", suffix=".csv") as samples:
            samples.write(f"# sumber: uji\n{missed},exe\n{caught}\n")
            samples.flush()
            result = self.quiet(bench.bench_fn_rate, 2, 0, samples.name)
        known = result["classes"]["known-malware"]
        self.assertEqual((known["silent"], known["threat"]), (1, 1))
        self.assertEqual(result["false_negative_rate_pct"], 50.0)
        self.assertEqual(result["classes"]["unknown-exec"]["review"], 2)

    def test_fn_rate_is_not_claimed_without_known_malware_samples(self):
        result = self.quiet(bench.bench_fn_rate, 1, 0, None)
        self.assertIsNone(result["false_negative_rate_pct"])
        self.assertNotIn("known-malware", result["classes"])

    def test_missing_verdict_is_reported_separately_from_silent(self):
        self.stack.severity_for = staticmethod(lambda a: None)
        result = self.quiet(bench.bench_fn_rate, 1, 0, None, poll_timeout=0.05)
        unknown = result["classes"]["unknown-exec"]
        self.assertEqual((unknown["no_verdict"], unknown["silent"]), (1, 0))
        self.assertFalse(result["valid"])

    def test_fn_rate_never_targets_a_registered_agent(self):
        self.quiet(bench.bench_fn_rate, 1, 0, None)
        self.assertEqual({a["agent"]["id"] for a in self.stack.alerts}, {"bench"})

    def test_invalid_sample_hash_is_rejected(self):
        with tempfile.NamedTemporaryFile("w") as samples:
            samples.write("bukan-hash\n")
            samples.flush()
            with self.assertRaisesRegex(SystemExit, "baris 1"):
                bench.load_known_samples(samples.name)

    def test_drop_measures_until_the_file_leaves_the_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            dropped = []

            def agent():
                while not dropped:
                    dropped.extend(Path(folder).glob("bench-*.com"))
                    time.sleep(0.005)
                dropped.append(bench.sha256_hex(dropped[0].read_bytes()))
                time.sleep(0.2)
                dropped[0].unlink()

            worker = threading.Thread(target=agent)
            worker.start()
            result = self.quiet(bench.bench_mttr_drop, 1, 0, folder, timeout=5)
            worker.join()
        self.assertEqual(dropped[1], bench.EICAR_HASH)
        self.assertEqual(result["stats"]["n"], 1)
        self.assertGreaterEqual(result["stats"]["mean"], 0.2)

    def test_drop_timeout_removes_test_file_and_keeps_the_report(self):
        with tempfile.TemporaryDirectory() as folder:
            result = self.quiet(bench.bench_mttr_drop, 1, 0, folder, timeout=0.1)
            self.assertEqual(list(Path(folder).iterdir()), [])
        self.assertEqual(result["stats"]["timeouts"], 1)

    def test_drop_pause_is_randomized_over_the_agent_poll_cycle(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(
            bench.random, "uniform", return_value=0
        ) as jitter:
            self.quiet(bench.bench_mttr_drop, 2, 0, folder, timeout=0.05)
        jitter.assert_called_once_with(0, 5)

    def test_confidence_interval_matches_known_values(self):
        self.assertEqual(bench.binomial_ci_pct(8, 8), [63.06, 100.0])
        self.assertEqual(bench.binomial_ci_pct(0, 30), [0.0, 11.57])


if __name__ == "__main__":
    unittest.main()
