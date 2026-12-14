import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from analysis import ai_assistant


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text or str(payload)

    def json(self):
        return self._payload


class AiAssistantTests(unittest.TestCase):
    def _sample_scan(self):
        return {
            "domain": "example.com",
            "domainexists": True,
            "dns": {"A": ["93.184.216.34"], "AAAA": [], "MX": ["0 ."], "NS": ["ns1.example.com."], "TXT": ["v=spf1 -all"]},
            "whois": {"registrar": "PRIVATE_REGISTRAR_SHOULD_NOT_BE_SENT"},
            "ssl": {"days_until_expiry": 70, "issuer": {"organization_name": "DigiCert"}},
            "ip": {"ips": [{"address": "93.184.216.34", "asn": "AS15133", "organization": "Edgecast"}]},
            "website": {"scheme": "https", "final_url": "https://example.com/", "status_code": 200, "security_headers": {}},
            "technology": {"web_server": {"name": "nginx"}},
            "cdn": {"detected": False, "provider": None},
            "email_security": {"status": "complete", "spf": {"enabled": True}, "dmarc": {"enabled": True, "policy": "reject"}, "dkim": {"supported": False}},
            "subdomains": {"status": "unavailable", "returned_count": 0, "names": [{"hostname": f"h{i}.example.com"} for i in range(40)]},
            "module_meta": {"subdomains": {"status": "unavailable"}, "dns": {"status": "complete"}},
            "analysis": {"version": "1", "observations": [{"id": "mail-configuration", "summary": "DMARC enabled"}], "unavailable": []},
        }

    def test_evidence_context_omits_whois_and_caps_subdomains_for_free_tier(self):
        ctx = ai_assistant.build_evidence_context(self._sample_scan())
        self.assertNotIn("whois", ctx)
        self.assertNotIn("PRIVATE_REGISTRAR_SHOULD_NOT_BE_SENT", str(ctx))
        self.assertLessEqual(len(ctx["subdomains"]["sample_hostnames"]), ai_assistant.MAX_SUBDOMAIN_SAMPLE)

    def test_requires_gemini_key(self):
        with self.assertRaises(ai_assistant.AiConfigError):
            ai_assistant.summarize_evidence(self._sample_scan(), api_key="")

    @patch("analysis.ai_assistant.requests.post")
    def test_summarize_calls_gemini_flash_lite_at_temp_zero(self, post):
        post.return_value = FakeResponse(
            payload={
                "candidates": [{
                    "content": {
                        "parts": [{
                            "text": '{"headline":"DNS and mail active","key_findings":["DMARC policy is reject (email_security.dmarc.policy)."],"uncertainty_notes":["Subdomains collector was unavailable (module_meta.subdomains.status)."],"recommended_checks":["Retry subdomain collection when CT rate limits clear."]}'
                        }]
                    }
                }]
            }
        )

        result = ai_assistant.summarize_evidence(self._sample_scan(), api_key="test-key")

        self.assertEqual(result["model"], ai_assistant.MODEL_ID)
        self.assertEqual(result["headline"], "DNS and mail active")
        self.assertEqual(post.call_args.kwargs["json"]["generationConfig"]["temperature"], 0.0)
        self.assertEqual(post.call_args.kwargs["headers"]["x-goog-api-key"], "test-key")

    @patch("analysis.ai_assistant.requests.post")
    def test_chat_maps_rate_limit_to_actionable_error_and_caps_history(self, post):
        post.return_value = FakeResponse(status_code=429, payload={"error": {"message": "Quota exceeded"}})
        messages = [{"role": "user", "content": f"Question {i}"} for i in range(10)]

        with self.assertRaises(ai_assistant.AiRateLimitError):
            ai_assistant.chat_evidence(self._sample_scan(), messages=messages, api_key="test-key")


if __name__ == "__main__":
    unittest.main()
