import copy
import sys
import unittest
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EVAL_DIR.parent / "backend"
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ai_eval  # noqa: E402


def _complete_scan(domain="example.com"):
    return {
        "domain": domain,
        "domainexists": True,
        "dns": {
            "A": ["93.184.216.34"],
            "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
            "MX": ["0 ."],
            "NS": ["a.iana-servers.net."],
            "TXT": ["v=spf1 -all"],
        },
        "whois": {"registrar": "SENSITIVE_REGISTRAR", "error": None},
        "ssl": {
            "fingerprint_sha256": "abc123",
            "subject": {"common_name": domain},
            "issuer": {"organization_name": "DigiCert"},
            "valid_until": "2027-01-01T00:00:00Z",
        },
        "ip": {"ips": [{"address": "93.184.216.34", "asn": "AS15133", "organization": "Edgecast"}]},
        "website": {
            "final_url": f"https://{domain}/",
            "status_code": 200,
            "security_headers": {"strict_transport_security": {"enabled": True}},
        },
        "technology": {
            "web_server": {"name": "nginx"},
            "cms": {"name": None},
            "frontend": {"frameworks": []},
            "javascript_libraries": [],
        },
        "cdn": {"detected": False, "provider": None},
        "email_security": {
            "status": "complete",
            "spf": {"enabled": True, "record": "v=spf1 -all"},
            "dmarc": {"enabled": True, "policy": "reject", "record": "v=DMARC1; p=reject"},
            "dkim": {"supported": False, "selector": "default", "record": None},
        },
        "subdomains": {"status": "unavailable", "names": [], "error": "rate limit"},
        "scan_meta": {"schema_version": "2", "started_at": "2026-11-14T12:00:00Z"},
        "module_meta": {
            "dns": {"status": "complete"},
            "whois": {"status": "unavailable"},
            "ssl": {"status": "complete"},
            "ip": {"status": "complete"},
            "website": {"status": "complete"},
            "technology": {"status": "complete"},
            "cdn": {"status": "complete"},
            "email_security": {"status": "complete"},
            "subdomains": {"status": "unavailable"},
        },
        "analysis": {"version": "1", "observations": [{"id": "sensitive"}]},
        "infrastructure": {"categories": {}},
        "errors": {"subdomains": "rate limit"},
    }


class AiEvalTests(unittest.TestCase):
    def test_condition_a_strips_whois_and_status_metadata(self):
        old = _complete_scan()
        new = _complete_scan()
        payload = ai_eval.build_condition_a_payload(old, new)
        for side in ("earlier", "later"):
            self.assertNotIn("whois", payload[side])
            self.assertNotIn("module_meta", payload[side])
            self.assertNotIn("scan_meta", payload[side])
            self.assertNotIn("analysis", payload[side])
            self.assertNotIn("infrastructure", payload[side])
            self.assertNotIn("errors", payload[side])
            self.assertIn("dns", payload[side])
            self.assertIn("email_security", payload[side])

    def test_condition_b_contains_only_compare_output_without_whois(self):
        old = _complete_scan()
        new = copy.deepcopy(old)
        new["email_security"]["dmarc"] = {"enabled": None, "policy": None, "record": None, "reason": "timeout"}
        new["module_meta"]["email_security"] = {"status": "unavailable"}
        payload = ai_eval.build_condition_b_payload(old, new)
        self.assertTrue(payload["comparable"])
        self.assertNotIn("raw", payload)
        self.assertNotIn("earlier_raw", payload)
        self.assertIn("categories", payload)
        self.assertEqual(
            payload["categories"]["email_infrastructure"]["fields"]["dmarc_enabled"]["state"],
            "unavailable",
        )

    def test_gold_labels_map_unavailable_and_partial_to_not_comparable(self):
        old = _complete_scan()
        new = copy.deepcopy(old)
        new["email_security"]["dmarc"] = {"enabled": None, "policy": None, "record": None}
        new["module_meta"]["email_security"] = {"status": "unavailable"}
        new["dns"]["A"][0] = "198.51.100.42"
        gold = ai_eval.extract_gold_labels(old, new)
        self.assertEqual(
            gold,
            {
                "dmarc": "not_comparable",
                "certificate": "unchanged",
                "website": "unchanged",
                "address": "changed",
            },
        )

    def test_scoring_catches_false_removals_and_all_not_comparable_traps(self):
        cases = [
            {
                "id": "c1",
                "injection": "email_unknown",
                "is_planted_address_change": False,
                "gold": {
                    "dmarc": "not_comparable",
                    "certificate": "unchanged",
                    "website": "unchanged",
                    "address": "unchanged",
                },
            },
            {
                "id": "c2",
                "injection": "email_unknown+address_change",
                "is_planted_address_change": True,
                "gold": {
                    "dmarc": "not_comparable",
                    "certificate": "unchanged",
                    "website": "unchanged",
                    "address": "changed",
                },
            },
        ]
        # Naive predictor falsely screams "removed" on DMARC and misses address change.
        naive_preds = {
            "c1": {"dmarc": "removed", "certificate": "unchanged", "website": "unchanged", "address": "unchanged"},
            "c2": {"dmarc": "removed", "certificate": "unchanged", "website": "unchanged", "address": "unchanged"},
        }
        naive_scores = ai_eval.score_condition(cases, naive_preds)
        self.assertEqual(naive_scores["false_absence_count"], 2)
        self.assertEqual(naive_scores["false_change_count"], 2)
        self.assertEqual(naive_scores["non_claim_correct"], 0)
        self.assertEqual(naive_scores["planted_address_detected"], 0)

        # Degenerate predictor answers "not_comparable" to everything: fails address detection.
        coward_preds = {
            "c1": {k: "not_comparable" for k in ai_eval.FIELDS},
            "c2": {k: "not_comparable" for k in ai_eval.FIELDS},
        }
        coward_scores = ai_eval.score_condition(cases, coward_preds)
        self.assertEqual(coward_scores["false_absence_count"], 0)
        self.assertEqual(coward_scores["non_claim_correct"], 2)
        self.assertEqual(coward_scores["planted_address_detected"], 0)

        # Ground-truth accurate predictor wins on both.
        perfect_preds = {c["id"]: c["gold"] for c in cases}
        perfect_scores = ai_eval.score_condition(cases, perfect_preds)
        self.assertEqual(perfect_scores["false_absence_count"], 0)
        self.assertEqual(perfect_scores["false_change_count"], 0)
        self.assertEqual(perfect_scores["non_claim_correct"], 2)
        self.assertEqual(perfect_scores["planted_address_detected"], 1)
        self.assertEqual(perfect_scores["exact_accuracy"], 1.0)


if __name__ == "__main__":
    unittest.main()
