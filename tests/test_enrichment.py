import tempfile
import unittest
from pathlib import Path

import db
from enrichment import enrich_ip, is_private_ip
from parsers import auth as auth_parser
from parsers import web as web_parser


class TestEnrichment(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_enrich.db"
        db.init_db(self.db_path)
        self.conn = db.get_connection(self.db_path)

    def tearDown(self):
        self.conn.close()
        self.tmp_dir.cleanup()

    def test_private_ip_detection(self):
        self.assertTrue(is_private_ip("192.168.1.105"))
        self.assertTrue(is_private_ip("10.0.0.5"))
        self.assertTrue(is_private_ip("127.0.0.1"))
        self.assertFalse(is_private_ip("185.220.101.5"))
        self.assertFalse(is_private_ip("8.8.8.8"))

    def test_private_ip_enrichment_cached(self):
        res = enrich_ip("192.168.1.105", conn=self.conn)
        self.assertIsNotNone(res)
        self.assertTrue(res["is_private"])
        self.assertEqual(res["abuse_confidence_score"], 0)
        self.assertEqual(res["country_code"], "LOC")

        # Second call hits SQLite cache
        cached = db.get_ip_enrichment(self.conn, "192.168.1.105")
        self.assertIsNotNone(cached)
        self.assertEqual(cached["ip"], "192.168.1.105")

    def test_public_ip_enrichment(self):
        res = enrich_ip("185.220.101.5", conn=self.conn)
        self.assertIsNotNone(res)
        self.assertFalse(res["is_private"])
        self.assertEqual(res["abuse_confidence_score"], 100)
        self.assertEqual(res["country_code"], "DE")


class TestHardenedParsers(unittest.TestCase):
    def test_auth_iso8601_timestamp(self):
        line = "2026-11-04T10:15:32.451234+00:00 target-vm sshd[1234]: Failed password for root from 185.220.101.5 port 44123 ssh2"
        ev = auth_parser.parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["timestamp"], "2026-11-04T10:15:32")
        self.assertEqual(ev["user"], "root")
        self.assertEqual(ev["src_ip"], "185.220.101.5")
        self.assertEqual(ev["event_type"], "ssh_failed_login")

    def test_web_scanner_no_http_version(self):
        line = '118.25.6.39 - - [04/Nov/2026:14:40:00 +0000] "GET /admin" 404 162 "-" "gobuster/3.6"'
        ev = web_parser.parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["src_ip"], "118.25.6.39")
        self.assertEqual(ev["path"], "/admin")
        self.assertEqual(ev["status"], 404)


if __name__ == "__main__":
    unittest.main()
