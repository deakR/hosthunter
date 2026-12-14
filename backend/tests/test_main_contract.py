import sys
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


if __name__ == "__main__":
    unittest.main()
