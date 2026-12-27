import tempfile
import unittest
from pathlib import Path

import db
from app import create_app
from engine.matcher import run_detection
from parsers import auth, web


class TestWebApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Create a temp database populated with sample logs and alerts
        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmp_dir.name) / "test_minisiem.db"
        db.init_db(cls.db_path)

        samples_dir = Path(__file__).resolve().parent.parent / "samples"
        auth_sample = samples_dir / "gen_auth.log"
        web_sample = samples_dir / "gen_access.log"

        if auth_sample.exists():
            events, _ = auth.parse_file(auth_sample, 2026)
            db.insert_events(events, cls.db_path)
        if web_sample.exists():
            events, _ = web.parse_file(web_sample, "web-server")
            db.insert_events(events, cls.db_path)

        # Run detection to populate alerts and alert_events
        run_detection(db_path=cls.db_path)

        cls.app = create_app(db_path=cls.db_path)
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.tmp_dir.cleanup()

    def test_overview_page_200(self):
        """Overview page loads successfully with stat cards, compromise banner, and tables."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        # Check key sections
        self.assertIn("Threat Intelligence Overview", html)
        self.assertIn("Total Alerts", html)
        self.assertIn("Critical & High Threats", html)
        self.assertIn("Unique Attacker IPs", html)
        self.assertIn("Monitored Events", html)
        self.assertIn("Threat Severity Distribution", html)
        self.assertIn("Top Attacker IPs", html)
        self.assertIn("Security Incidents & Alerts", html)
        # Check rule presence in alerts
        self.assertIn("SSH brute force", html)
        # Check compromise banner
        self.assertIn("POTENTIAL SYSTEM COMPROMISE", html)
        self.assertIn("203.0.113.50", html)

    def test_overview_severity_filter(self):
        """Filtering by severity returns matching alerts."""
        resp = self.client.get("/?severity=high")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Filtered by:", html)
        self.assertIn("HIGH", html)

    def test_overview_status_filter(self):
        """Filtering by status returns matching alerts."""
        resp = self.client.get("/?status=new")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Filtered by:", html)

    def test_overview_ip_filter(self):
        """Filtering by attacker IP returns matching alerts."""
        resp = self.client.get("/?ip=203.0.113.50")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Filtered by:", html)
        self.assertIn("203.0.113.50", html)

    def test_overview_search_query(self):
        """Search query filters alerts."""
        resp = self.client.get("/?q=SQL")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Search:", html)

    def test_alert_detail_page_200(self):
        """Alert detail page renders alert metadata, compromise alert, and raw log lines."""
        resp = self.client.get("/alerts/1")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        self.assertIn("Alert #1", html)
        self.assertIn("MITRE ATT&CK Mapping", html)
        self.assertIn("Attack Timeline", html)
        self.assertIn("Correlated Forensic Evidence", html)
        self.assertIn("Incident Triage & Remediation", html)
        # Verify raw log lines are present in the response
        self.assertIn("raw-log-code", html)
        self.assertIn("Failed password for root", html)

    def test_alert_detail_404_invalid_id(self):
        """Non-existent alert ID returns 404."""
        resp = self.client.get("/alerts/999999")
        self.assertEqual(resp.status_code, 404)
        html = resp.get_data(as_text=True)
        self.assertIn("Resource Not Found", html)

    def test_triage_status_update_api(self):
        """POST /api/alerts/<id>/status updates alert status and notes."""
        resp = self.client.post(
            "/api/alerts/1/status",
            json={"status": "investigating", "notes": "Host isolated by SOC."},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["status"], "investigating")

        # Verify DB updated
        conn = db.get_connection(self.db_path)
        row = conn.execute("SELECT status, analyst_notes FROM alerts WHERE id = 1").fetchone()
        self.assertEqual(row["status"], "investigating")
        self.assertEqual(row["analyst_notes"], "Host isolated by SOC.")
        conn.close()

    def test_export_endpoints(self):
        """Test log, JSON, and CSV export endpoints."""
        # 1. Raw log file export
        resp = self.client.get("/alerts/1/export/log")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "text/plain")
        self.assertIn("Failed password", resp.get_data(as_text=True))

        # 2. JSON bundle export
        resp = self.client.get("/alerts/1/export/json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "application/json")
        data = resp.get_json()
        self.assertIn("alert", data)
        self.assertIn("events", data)

        # 3. CSV alerts export
        resp = self.client.get("/export/alerts.csv")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "text/csv")
        self.assertIn("SSH-001", resp.get_data(as_text=True))

        # 4. Firewall blocklist export (ufw & iptables)
        resp_ufw = self.client.get("/export/blocklist?format=ufw")
        self.assertEqual(resp_ufw.status_code, 200)
        self.assertIn("ufw deny from", resp_ufw.get_data(as_text=True))

        resp_ipt = self.client.get("/export/blocklist?format=iptables")
        self.assertEqual(resp_ipt.status_code, 200)
        self.assertIn("iptables -A INPUT -s", resp_ipt.get_data(as_text=True))

    def test_logs_explorer_page_200(self):
        """Logs explorer renders paginated events and supports filtering."""
        resp = self.client.get("/logs")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Live Log Explorer", html)
        self.assertIn("Matching Events", html)

        resp_filtered = self.client.get("/logs?source=auth.log&ip=203.0.113.50")
        self.assertEqual(resp_filtered.status_code, 200)
        self.assertIn("203.0.113.50", resp_filtered.get_data(as_text=True))

    def test_rules_catalog_page_200(self):
        """Rules catalog page loads and displays loaded YAML rules."""
        resp = self.client.get("/rules")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Detection Rules Catalog", html)
        self.assertIn("SSH-001", html)
        self.assertIn("WEB-002", html)

    def test_trigger_detection_api(self):
        """Triggering detection re-runs rules and returns counts."""
        resp = self.client.post("/api/detection/run")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertGreater(data["rules_loaded"], 0)
        self.assertGreater(data["alerts_generated"], 0)

    def test_api_stats_json(self):
        """API stats endpoint returns JSON with counts."""
        resp = self.client.get("/api/stats")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("total_events", data)
        self.assertIn("total_alerts", data)
        self.assertIn("severities", data)
        self.assertGreater(data["total_events"], 0)
        self.assertGreater(data["total_alerts"], 0)

    def test_empty_database_handling(self):
        """App handles empty database gracefully without division by zero or errors."""
        empty_dir = tempfile.TemporaryDirectory()
        try:
            empty_db = Path(empty_dir.name) / "empty.db"
            db.init_db(empty_db)
            empty_app = create_app(db_path=empty_db)
            empty_app.config["TESTING"] = True
            client = empty_app.test_client()

            resp = client.get("/")
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)
            self.assertIn("0 Incidents", html)
            self.assertIn("No alerts found", html)
        finally:
            empty_dir.cleanup()


if __name__ == "__main__":
    unittest.main()
