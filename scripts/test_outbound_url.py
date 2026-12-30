"""validate_outbound_url harus menolak alamat privat, apa pun bunyi pesan errornya."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fleet import security


class TestOutboundUrl(unittest.TestCase):
    def test_rejects_private_and_internal_hosts(self):
        with mock.patch.object(security, "_allowed_local_hosts", return_value=set()):
            for host in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "[::1]", "localhost", "db.internal"):
                # resolve_dns=False: hanya pemeriksaan literal yang boleh menolak di sini
                with self.subTest(host=host), self.assertRaises(ValueError):
                    security.validate_outbound_url(f"https://{host}/v1", resolve_dns=False)

    def test_rejects_name_that_resolves_to_private_ip(self):
        infos = [(0, 0, 0, "", ("192.168.1.10", 443))]
        with mock.patch.object(security, "_allowed_local_hosts", return_value=set()), \
             mock.patch.object(security.socket, "getaddrinfo", return_value=infos), \
             self.assertRaises(ValueError):
            security.validate_outbound_url("https://example.com/v1")

    def test_accepts_public_ip(self):
        url = "https://1.1.1.1/v1"
        self.assertEqual(security.validate_outbound_url(url, resolve_dns=False), url)


if __name__ == "__main__":
    unittest.main()
