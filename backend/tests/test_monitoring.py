import tempfile
import unittest
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from analysis.compare import make_snapshot
import monitoring


def _scan(
    domain="example.com",
    ip="192.0.2.1",
    ipv6="2001:db8::1",
    cdn_detected=False,
    cdn_provider=None,
    dmarc_policy="reject",
    dmarc_enabled=True,
    nameservers=None,
    cert_fp="fp-1",
    days_until_expiry=90,
    email_status="complete",
):
    return {
        "domain": domain,
        "domainexists": True,
        "dns": {
            "A": [ip] if ip else [],
            "AAAA": [ipv6] if ipv6 else [],
            "MX": ["10 mail.example.com."],
            "NS": nameservers or ["ns1.example.com.", "ns2.example.com."],
            "TXT": ["v=spf1 -all"],
        },
        "whois": {"registrar": "Example Registrar", "name_servers": ["ns1.example.com."]},
        "ssl": {
            "fingerprint_sha256": cert_fp,
            "subject": {"common_name": domain},
            "issuer": {"organization_name": "DigiCert"},
            "valid_until": "2027-06-01T00:00:00Z",
            "days_until_expiry": days_until_expiry,
        },
        "ip": {"ips": [{"address": ip, "asn": "AS15133", "organization": "Edge"}] if ip else []},
        "website": {"final_url": f"https://{domain}/", "status_code": 200, "security_headers": {}},
        "technology": {"frontend": {"frameworks": []}},
        "cdn": {"detected": cdn_detected, "provider": cdn_provider},
        "email_security": {
            "status": email_status,
            "spf": {"enabled": True, "record": "v=spf1 -all"},
            "dmarc": {"enabled": dmarc_enabled, "policy": dmarc_policy, "record": f"v=DMARC1; p={dmarc_policy}"},
            "dkim": {"supported": False, "selector": "default", "record": None},
        },
        "subdomains": {"status": "complete", "names": [], "returned_count": 0},
        "scan_meta": {"schema_version": "2", "started_at": "2026-12-14T10:00:00Z"},
        "module_meta": {
            "dns": {"status": "complete"},
            "whois": {"status": "complete"},
            "ssl": {"status": "complete"},
            "ip": {"status": "complete"},
            "website": {"status": "complete"},
            "technology": {"status": "complete"},
            "cdn": {"status": "complete"},
            "email_security": {"status": email_status},
            "subdomains": {"status": "complete"},
        },
        "analysis": {"version": "1", "observations": [], "unavailable": []},
    }


class MonitorRuleTests(unittest.TestCase):
    def test_timeout_never_triggers_dmarc_or_tls_removal_alert(self):
        old_snap = make_snapshot(_scan(), captured_at="2026-12-14T10:00:00Z")
        timed_out = _scan()
        timed_out["email_security"] = {
            "status": "unavailable",
            "spf": {"enabled": None, "record": None},
            "dmarc": {"enabled": None, "policy": None, "record": None},
            "dkim": {"supported": "Unknown", "selector": None},
        }
        timed_out["module_meta"]["email_security"] = {"status": "unavailable"}
        new_snap = make_snapshot(timed_out, captured_at="2026-12-14T11:00:00Z")

        outcome = monitoring.evaluate_monitor_diff(old_snap, new_snap, timed_out)

        self.assertEqual(outcome["alerts"], [])
        self.assertGreater(len(outcome["withheld"]), 0)

    def test_suppresses_cloudflare_ip_churn_when_control_fields_stay_stable(self):
        old_snap = make_snapshot(
            _scan(ip="104.16.1.1", ipv6="2606:4700::1", cdn_detected=True, cdn_provider="Cloudflare"),
            captured_at="2026-12-14T10:00:00Z",
        )
        new_scan = _scan(ip="104.16.1.2", ipv6="2606:4700::2", cdn_detected=True, cdn_provider="Cloudflare")
        new_snap = make_snapshot(new_scan, captured_at="2026-12-14T11:00:00Z")

        outcome = monitoring.evaluate_monitor_diff(old_snap, new_snap, new_scan)

        self.assertEqual(outcome["alerts"], [])
        self.assertEqual(len(outcome["suppressed"]), 1)
        self.assertEqual(outcome["suppressed"][0]["rule"], "cdn_ip_churn")

    def test_fires_high_alerts_when_dmarc_nameservers_or_cdn_change_together(self):
        old_snap = make_snapshot(
            _scan(ip="104.16.1.1", cdn_detected=True, cdn_provider="Cloudflare", dmarc_policy="reject"),
            captured_at="2026-12-14T10:00:00Z",
        )
        shifted = _scan(
            ip="198.51.100.9",
            cdn_detected=False,
            cdn_provider=None,
            dmarc_policy="none",
            nameservers=["ns9.other.com."],
            days_until_expiry=7,
        )
        new_snap = make_snapshot(shifted, captured_at="2026-12-14T11:00:00Z")

        outcome = monitoring.evaluate_monitor_diff(old_snap, new_snap, shifted)

        rules = {alert["rule"] for alert in outcome["alerts"]}
        self.assertIn("dmarc_change", rules)
        self.assertIn("nameservers_change", rules)
        self.assertIn("cdn_change", rules)
        self.assertIn("certificate_expiring", rules)


class MonitorStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "monitoring.db"
        self.store = monitoring.MonitorStore(self.db_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_baseline_then_drift_check_saves_alerts_and_acknowledges(self):
        monitor = self.store.add_monitor("example.com", interval_minutes=60)
        first = _scan(dmarc_policy="reject")
        second = _scan(dmarc_policy="none")

        baseline = self.store.run_monitor_check(monitor["id"], lambda _domain: first)
        self.assertEqual(baseline["status"], "baseline")
        self.assertEqual(baseline["alert_count"], 0)

        drift = self.store.run_monitor_check(monitor["id"], lambda _domain: second)
        self.assertEqual(drift["status"], "alert_triggered")
        self.assertEqual(drift["alert_count"], 1)

        listing = self.store.list_state()
        self.assertEqual(len(listing["monitors"]), 1)
        self.assertEqual(len(listing["alerts"]), 1)
        alert_id = listing["alerts"][0]["id"]
        self.assertFalse(listing["alerts"][0]["acknowledged"])

        acked = self.store.acknowledge_alert(alert_id)
        self.assertTrue(acked["acknowledged"])

        self.store.delete_monitor(monitor["id"])
        after_delete = self.store.list_state()
        self.assertEqual(after_delete["monitors"], [])
        self.assertEqual(after_delete["alerts"], [])


if __name__ == "__main__":
    unittest.main()
