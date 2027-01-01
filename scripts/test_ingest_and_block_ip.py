"""Unit tests for universal alert ingestion (Falco, Suricata EVE, Generic) and block_ip validation."""

import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fleet import ingest as fleet_ingest
from fleet import security as fleet_sec


def _load_fleet_monitor():
    spec = importlib.util.spec_from_file_location("fleet_monitor_v21_test", ROOT / "fleet-monitor.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestIngestNormalizers(unittest.TestCase):
    def test_falco_normalizer_maps_priority_and_mitre(self):
        ev = fleet_ingest.normalize_external_alert(
            "falco",
            {
                "rule": "Terminal shell in container",
                "priority": "Critical",
                "hostname": "prod-node-1",
                "output": "A shell was spawned in container (proc.cmdline=sh -i)",
                "tags": ["container", "mitre_execution", "T1059.004"],
                "output_fields": {
                    "proc.cmdline": "sh -i",
                    "proc.pname": "nginx",
                    "fd.rip": "198.51.100.42",
                },
            },
        )
        self.assertEqual(ev["source"], "falco")
        self.assertEqual(ev["severity"], "CRITICAL")
        self.assertEqual(ev["agent_id"], "ext-falco-prod-node-1")
        self.assertEqual(ev["command_line"], "sh -i")
        self.assertIn("T1059.004", ev["mitre_ids"])
        self.assertEqual(ev["remote_ip"], "198.51.100.42")

    def test_suricata_eve_normalizer_extracts_flow_and_severity(self):
        ev = fleet_ingest.normalize_external_alert(
            "suricata",
            {
                "timestamp": "2027-01-01T12:00:00Z",
                "host": "opnsense-01",
                "src_ip": "192.168.10.22",
                "dest_ip": "203.0.113.77",
                "dest_port": 443,
                "proto": "TCP",
                "event_type": "alert",
                "alert": {
                    "signature": "ET MALWARE Observed C2 Domain T1071.001",
                    "signature_id": 2045123,
                    "severity": 1,
                    "category": "A Network Trojan was detected",
                },
            },
        )
        self.assertEqual(ev["source"], "suricata")
        self.assertEqual(ev["severity"], "CRITICAL")
        self.assertEqual(ev["rule_id"], "suricata-2045123")
        self.assertEqual(ev["path"], "203.0.113.77")
        self.assertIn("T1071.001", ev["mitre_ids"])

    def test_generic_normalizer_and_unsupported_source(self):
        ev = fleet_ingest.normalize_external_alert(
            "generic",
            {
                "source": "crowdsec",
                "host": "edge-gw",
                "title": "SSH brute-force detected",
                "severity": "high",
                "ip": "198.51.100.99",
                "mitre_id": "T1110",
            },
        )
        self.assertEqual(ev["source"], "crowdsec")
        self.assertEqual(ev["severity"], "HIGH")
        self.assertEqual(ev["path"], "198.51.100.99")
        self.assertIn("T1110", ev["mitre_ids"])

        with self.assertRaises(ValueError):
            fleet_ingest.normalize_external_alert("unknown-feed", {"title": "x"})


class TestBlockIpValidation(unittest.TestCase):
    def test_protected_and_invalid_ips_rejected(self):
        for bad in (
            "",
            "not-an-ip",
            "198.51.100.0/24",
            "127.0.0.1",
            "::1",
            "100.64.10.20",
            "1.1.1.1",
            "8.8.8.8",
            "192.168.1.1",
            "10.0.0.1",
        ):
            self.assertTrue(fleet_sec.is_protected_ip(bad, allow_private=False), f"must protect {bad}")

        self.assertTrue(fleet_sec.valid_ip_target("198.51.100.42"))
        self.assertFalse(fleet_sec.is_protected_ip("198.51.100.42", allow_private=False))
        self.assertFalse(fleet_sec.is_protected_ip("2001:db8::42", allow_private=False))

    def test_fleet_monitor_validate_command_accepts_block_and_unblock_ip(self):
        fm = _load_fleet_monitor()
        cmd = fm._validate_command(
            {"agent_id": "009", "action": "block_ip", "target": "198.51.100.42", "by": "analyst"}
        )
        self.assertEqual(cmd["action"], "block_ip")
        self.assertEqual(cmd["target"], "198.51.100.42")

        cmd2 = fm._validate_command(
            {"agent_id": "009", "action": "unblock_ip", "target": "198.51.100.42", "by": "analyst"}
        )
        self.assertEqual(cmd2["action"], "unblock_ip")

        with self.assertRaises(ValueError):
            fm._validate_command(
                {"agent_id": "009", "action": "block_ip", "target": "127.0.0.1", "by": "analyst"}
            )
        with self.assertRaises(ValueError):
            fm._validate_command(
                {"agent_id": "009", "action": "block_ip", "target": "100.124.254.89", "by": "analyst"}
            )


if __name__ == "__main__":
    unittest.main()
