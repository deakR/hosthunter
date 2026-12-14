import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

import main
from main import ScanRequest, scan


BASE_RESULTS = {
    "dns": {"domainexists": True, "dns": {"A": ["192.0.2.1"]}},
    "whois": {"registrar": "Example Registrar"},
    "ssl": {"days_until_expiry": 100},
    "ip": {"ips": []},
    "website": {"status_code": 200},
    "technology": {"frontend": {"frameworks": []}},
    "cdn": {"detected": False},
    "email_security": {"spf": {"enabled": False}},
}


def result_for(key):
    return BASE_RESULTS[key]


class MainContractTests(unittest.TestCase):
    def _patch_collectors(self, subdomains):
        return patch.multiple(
            "main",
            dns_lookup=lambda domain: result_for("dns"),
            whois_lookup=lambda domain: result_for("whois"),
            ssl_lookup=lambda domain, context=None: result_for("ssl"),
            ip_lookup=lambda domain, context=None: result_for("ip"),
            website_lookup=lambda domain, context=None: result_for("website"),
            technology_lookup=lambda domain, context=None: result_for("technology"),
            cdn_lookup=lambda domain, context=None: result_for("cdn"),
            email_security_lookup=lambda domain: result_for("email_security"),
            subdomain_lookup=lambda domain: subdomains,
        )

    def test_adds_subdomains_and_analysis_without_renaming_existing_fields(self):
        subdomains = {"status": "complete", "names": [], "returned_count": 0}
        with self._patch_collectors(subdomains), patch(
            "main.build_analysis", return_value={"version": "1", "observations": [], "unavailable": []}
        ):
            response = scan(ScanRequest(domain="example.com"))

        self.assertEqual(response["domain"], "example.com")
        self.assertTrue(response["domainexists"])
        for key in BASE_RESULTS:
            self.assertIn(key, response)
        self.assertEqual(response["subdomains"], subdomains)
        self.assertEqual(response["analysis"]["version"], "1")
        self.assertNotIn("errors", response)

    def test_mirrors_subdomain_error_without_dropping_other_results(self):
        subdomains = {
            "status": "partial",
            "names": [{"hostname": "api.example.com"}],
            "returned_count": 1,
            "error": "provider timeout",
        }
        with self._patch_collectors(subdomains), patch(
            "main.build_analysis", return_value={"version": "1", "observations": [], "unavailable": []}
        ):
            response = scan(ScanRequest(domain="example.com"))

        self.assertEqual(response["subdomains"], subdomains)
        self.assertEqual(response["errors"]["subdomains"], "provider timeout")
        self.assertIn("whois", response)
        self.assertIn("website", response)

    def test_analysis_failure_preserves_scan_modules(self):
        subdomains = {"status": "complete", "names": [], "returned_count": 0}
        with self._patch_collectors(subdomains), patch(
            "main.build_analysis", side_effect=RuntimeError("unexpected")
        ):
            response = scan(ScanRequest(domain="example.com"))

        self.assertEqual(response["subdomains"], subdomains)
        self.assertIn("dns", response)
        self.assertIn("website", response)
        self.assertEqual(response["analysis"]["observations"], [])
        self.assertEqual(response["errors"]["analysis"], "Analysis layer unavailable")


class SnapshotAndCompareEndpointsTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)

    def _scan_payload(self, domain="example.com", ip="192.0.2.1", started_at="2026-11-14T10:00:00Z"):
        return {
            "domain": domain,
            "domainexists": True,
            "dns": {"A": [ip], "AAAA": [], "MX": [], "NS": [], "TXT": []},
            "whois": {"registrar": "Example Registrar"},
            "ssl": {"days_until_expiry": 100},
            "ip": {"ips": []},
            "website": {"status_code": 200, "final_url": f"https://{domain}/"},
            "technology": {"frontend": {"frameworks": []}},
            "cdn": {"detected": False},
            "email_security": {"spf": {"enabled": False}, "status": "complete"},
            "subdomains": {"status": "complete", "names": [], "returned_count": 0},
            "scan_meta": {"schema_version": "2", "started_at": started_at},
            "module_meta": {
                module: {"status": "complete"}
                for module in [
                    "dns", "whois", "ssl", "ip", "website",
                    "technology", "cdn", "email_security", "subdomains",
                ]
            },
            "analysis": {"version": "1", "observations": [], "unavailable": []},
        }

    def test_snapshot_endpoint_builds_snapshot_and_validates_payload(self):
        response = self.client.post(
            "/snapshot",
            json={
                "scan": self._scan_payload(),
                "captured_at": "2026-11-14T12:00:00Z",
            },
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["domain"], "example.com")
        self.assertEqual(body["captured_at"], "2026-11-14T12:00:00Z")
        self.assertIn("content_hash", body)
        self.assertIn("categories", body["normalized"])

        for invalid in [{"scan": {}}, {"scan": {"domain": ""}}, {"scan": {"domain": 123}}, {}]:
            bad = self.client.post("/snapshot", json=invalid)
            self.assertEqual(bad.status_code, 422)

    def test_compare_endpoint_compares_snapshots_and_validates_payload(self):
        first = self.client.post(
            "/snapshot",
            json={"scan": self._scan_payload(ip="192.0.2.1"), "captured_at": "2026-11-14T10:00:00Z"},
        ).json()
        second = self.client.post(
            "/snapshot",
            json={"scan": self._scan_payload(ip="192.0.2.2"), "captured_at": "2026-11-14T11:00:00Z"},
        ).json()

        response = self.client.post("/compare", json={"first": first, "second": second})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["comparable"])
        self.assertFalse(body["identical_evidence"])
        self.assertEqual(
            body["categories"]["web_delivery"]["fields"]["ipv4_addresses"]["state"],
            "changed",
        )

        invalid_cases = [
            {"first": {"captured_at": "2026-11-14T10:00:00Z", "normalized": {"categories": {}}}, "second": second},
            {"first": {"domain": "example.com", "normalized": {"categories": {}}}, "second": second},
            {"first": {"domain": "example.com", "captured_at": "2026-11-14T10:00:00Z", "normalized": {}}, "second": second},
            {"first": first, "second": {"domain": "example.com", "captured_at": "", "normalized": {"categories": {}}}},
        ]
        for invalid in invalid_cases:
            bad = self.client.post("/compare", json=invalid)
            self.assertEqual(bad.status_code, 422)


class MonitorAndAiEndpointsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.original_store = main.MONITOR_STORE
        import monitoring
        main.MONITOR_STORE = monitoring.MonitorStore(Path(self.tmp.name) / "test_monitors.db")
        self.client = TestClient(main.app)

    def tearDown(self):
        main.MONITOR_STORE = self.original_store
        self.tmp.cleanup()

    def test_monitor_crud_and_immediate_check_endpoints(self):
        created = self.client.post("/monitors", json={"domain": "Example.COM", "interval_minutes": 60})
        self.assertEqual(created.status_code, 200)
        monitor = created.json()
        self.assertEqual(monitor["domain"], "example.com")

        baseline_scan = SnapshotAndCompareEndpointsTests._scan_payload(self, ip="192.0.2.1")
        with patch("main.scan", return_value=baseline_scan):
            first_run = self.client.post(f"/monitors/{monitor['id']}/run")
        self.assertEqual(first_run.status_code, 200)
        self.assertEqual(first_run.json()["status"], "baseline")

        shifted_scan = SnapshotAndCompareEndpointsTests._scan_payload(self, ip="192.0.2.9")
        with patch("main.scan", return_value=shifted_scan):
            second_run = self.client.post(f"/monitors/{monitor['id']}/run")
        self.assertEqual(second_run.status_code, 200)
        self.assertEqual(second_run.json()["alert_count"], 1)

        listing = self.client.get("/monitors").json()
        self.assertEqual(len(listing["monitors"]), 1)
        self.assertEqual(len(listing["alerts"]), 1)
        alert_id = listing["alerts"][0]["id"]

        ack = self.client.post(f"/monitors/alerts/{alert_id}/ack")
        self.assertEqual(ack.status_code, 200)
        self.assertTrue(ack.json()["acknowledged"])

        deleted = self.client.delete(f"/monitors/{monitor['id']}")
        self.assertEqual(deleted.status_code, 200)
        self.assertTrue(deleted.json()["deleted"])

    def test_ai_endpoints_return_actionable_errors_and_grounded_replies(self):
        scan_payload = SnapshotAndCompareEndpointsTests._scan_payload(self)
        with patch.dict("os.environ", {}, clear=True):
            missing = self.client.post("/ai/summarize", json={"scan": scan_payload})
        self.assertEqual(missing.status_code, 400)

        with patch("main.summarize_evidence", return_value={
            "model": "gemini-3.5-flash-lite",
            "headline": "Scan summary",
            "key_findings": ["IPv4 resolved (dns.A)."],
            "uncertainty_notes": [],
            "recommended_checks": [],
        }) as summ:
            ok_sum = self.client.post(
                "/ai/summarize",
                headers={"X-Gemini-Api-Key": "session-key"},
                json={"scan": scan_payload},
            )
        self.assertEqual(ok_sum.status_code, 200)
        self.assertEqual(ok_sum.json()["headline"], "Scan summary")
        self.assertEqual(summ.call_args.kwargs["api_key"], "session-key")

        with patch("main.chat_evidence", return_value={"model": "gemini-3.5-flash-lite", "reply": "Verified DNS A."}):
            ok_chat = self.client.post(
                "/ai/chat",
                headers={"X-Gemini-Api-Key": "session-key"},
                json={"scan": scan_payload, "messages": [{"role": "user", "content": "What changed?"}]},
            )
        self.assertEqual(ok_chat.status_code, 200)
        self.assertEqual(ok_chat.json()["reply"], "Verified DNS A.")


class HostingContractTests(unittest.TestCase):
    def test_health_endpoint_returns_ok_and_schema_version(self):
        client = TestClient(main.app)
        response = client.get("/health")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["schema_version"], main.SCHEMA_VERSION)

    def test_register_frontend_routes_serves_built_bundle_and_leaves_missing_404(self):
        from fastapi import FastAPI

        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp)
            (dist_dir / "index.html").write_text("<!doctype html><html><body>HostHunter</body></html>", encoding="utf-8")
            (dist_dir / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")
            assets_dir = dist_dir / "assets"
            assets_dir.mkdir()
            (assets_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")

            fresh_app = FastAPI()
            main.register_frontend_routes(fresh_app, dist_dir)
            main.register_frontend_routes(fresh_app, dist_dir)

            client = TestClient(fresh_app)
            index_res = client.get("/")
            self.assertEqual(index_res.status_code, 200)
            self.assertIn("text/html", index_res.headers["content-type"])
            self.assertIn("HostHunter", index_res.text)

            favicon_res = client.get("/favicon.svg")
            self.assertEqual(favicon_res.status_code, 200)
            self.assertIn("<svg>", favicon_res.text)

            asset_res = client.get("/assets/app.js")
            self.assertEqual(asset_res.status_code, 200)
            self.assertIn("console.log('ok');", asset_res.text)

            self.assertEqual(client.get("/missing.txt").status_code, 404)

    def test_root_entrypoint_exports_app_and_serves_health(self):
        import importlib.util

        root_main_path = BACKEND_DIR.parent / "main.py"
        spec = importlib.util.spec_from_file_location("hosthunter_root_entrypoint_test", root_main_path)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        self.assertTrue(hasattr(module, "app"))
        response = TestClient(module.app).get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")


if __name__ == "__main__":
    unittest.main()
