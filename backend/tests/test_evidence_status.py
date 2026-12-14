import http.server
import io
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns.resolver
import requests


BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main
from main import ScanRequest, scan
from modules import dns_module, email_security_module
from utils import http_client


def _stub(result):
    return lambda domain, context=None: result


def _txt_answer(*texts):
    answers = []
    for text in texts:
        answer = MagicMock()
        answer.to_text.return_value = f'"{text}"'
        answers.append(answer)
    return answers


class ScanOrchestrationTests(unittest.TestCase):
    def _collectors(self, **overrides):
        stubs = {
            "dns_lookup": _stub({"domainexists": True, "dns": {"A": ["192.0.2.1"]}, "status": "complete"}),
            "whois_lookup": _stub({"registrar": "Example Registrar"}),
            "ssl_lookup": _stub({"days_until_expiry": 100}),
            "ip_lookup": _stub({"ips": []}),
            "website_lookup": _stub({"status_code": 200}),
            "technology_lookup": _stub({"frontend": {"frameworks": []}}),
            "cdn_lookup": _stub({"detected": False}),
            "email_security_lookup": _stub({"spf": {"enabled": True}, "status": "complete"}),
            "subdomain_lookup": _stub({"status": "complete", "names": [], "returned_count": 0}),
        }
        stubs.update(overrides)
        return patch.multiple("main", **stubs)

    def test_slow_collector_times_out_without_losing_other_modules(self):
        def slow_whois(domain):
            time.sleep(1)
            return {"registrar": "late"}

        with self._collectors(whois_lookup=slow_whois), patch.object(main, "SCAN_DEADLINE_SECONDS", 0.2):
            started = time.monotonic()
            response = scan(ScanRequest(domain="example.com"))
            elapsed = time.monotonic() - started

        self.assertLess(elapsed, 0.9)
        self.assertEqual(response["module_meta"]["whois"]["status"], "timeout")
        self.assertIn("whois", response["errors"])
        self.assertEqual(response["website"], {"status_code": 200})
        self.assertEqual(response["module_meta"]["website"]["status"], "complete")

    def test_crashing_collector_is_isolated(self):
        def broken(domain, context=None):
            raise RuntimeError("internal detail that must not leak")

        with self._collectors(cdn_lookup=broken):
            response = scan(ScanRequest(domain="example.com"))

        self.assertEqual(response["module_meta"]["cdn"]["status"], "error")
        self.assertEqual(response["errors"]["cdn"], "Collector failed unexpectedly")
        self.assertNotIn("internal detail", str(response))
        self.assertEqual(response["dns"], {"A": ["192.0.2.1"]})

    def test_scan_and_module_metadata_are_added(self):
        with self._collectors():
            response = scan(ScanRequest(domain="example.com"))

        self.assertEqual(response["scan_meta"]["schema_version"], main.SCHEMA_VERSION)
        self.assertEqual(response["infrastructure"]["domain"], "example.com")
        self.assertEqual(response["infrastructure"]["categories"]["web_delivery"]["ipv4_addresses"]["value"],
                         ["192.0.2.1"])
        self.assertEqual(set(response["module_meta"]), {
            "dns", "whois", "ssl", "ip", "website", "technology", "cdn", "email_security", "subdomains",
        })
        self.assertNotIn("errors", response)

    def test_unresolved_dns_types_are_reported_in_module_meta(self):
        partial_dns = {
            "domainexists": True,
            "dns": {"A": ["192.0.2.1"], "AAAA": [], "MX": [], "NS": [], "TXT": []},
            "error": "DNS lookup timed out",
            "unresolved_record_types": ["MX", "NS", "TXT"],
            "status": "partial",
        }
        with self._collectors(dns_lookup=_stub(partial_dns)):
            response = scan(ScanRequest(domain="example.com"))

        self.assertEqual(response["module_meta"]["dns"]["status"], "partial")
        self.assertEqual(response["module_meta"]["dns"]["unresolved_record_types"], ["MX", "NS", "TXT"])


class DnsStatusTests(unittest.TestCase):
    def test_timeout_marks_remaining_record_types_unresolved(self):
        def resolve(self, domain, record_type):
            if record_type == "A":
                return ["192.0.2.1"]
            if record_type == "AAAA":
                raise dns.resolver.NoAnswer()
            raise dns.resolver.LifetimeTimeout(timeout=5, errors=[])

        with patch.object(dns.resolver.Resolver, "resolve", resolve):
            result = dns_module.dns_lookup("example.com")

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["unresolved_record_types"], ["MX", "NS", "TXT"])
        self.assertEqual(result["dns"]["A"], ["192.0.2.1"])

    def test_complete_lookup_has_no_unresolved_types(self):
        with patch.object(dns.resolver.Resolver, "resolve", lambda self, d, t: ["x"]):
            result = dns_module.dns_lookup("example.com")

        self.assertEqual(result["status"], "complete")
        self.assertNotIn("unresolved_record_types", result)


class EmailUnknownVersusAbsentTests(unittest.TestCase):
    def _lookup(self, behaviour):
        def resolve(name, record_type, lifetime):
            outcome = behaviour(name)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with patch.object(email_security_module.dns.resolver, "resolve", side_effect=resolve):
            return email_security_module.email_security_lookup("example.com")

    def test_timeout_is_unknown_not_absent(self):
        result = self._lookup(lambda name: dns.resolver.LifetimeTimeout(timeout=5, errors=[]))

        self.assertIsNone(result["spf"]["enabled"])
        self.assertIsNone(result["dmarc"]["enabled"])
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(len(result["dkim"]["unchecked_selectors"]), len(email_security_module.COMMON_DKIM_SELECTORS))

    def test_answered_without_records_is_absent(self):
        result = self._lookup(lambda name: dns.resolver.NoAnswer() if not name.startswith("_dmarc") else dns.resolver.NXDOMAIN())

        self.assertIs(result["spf"]["enabled"], False)
        self.assertIs(result["dmarc"]["enabled"], False)
        self.assertEqual(result["status"], "complete")

    def test_nonexistent_domain_is_unavailable(self):
        result = self._lookup(lambda name: dns.resolver.NXDOMAIN())

        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["spf"]["enabled"])
        self.assertIsNone(result["dmarc"]["enabled"])

    def test_dmarc_timeout_is_partial(self):
        def behaviour(name):
            if name == "example.com":
                return _txt_answer("v=spf1 -all")
            if name.startswith("_dmarc"):
                return dns.resolver.LifetimeTimeout(timeout=5, errors=[])
            return dns.resolver.NXDOMAIN()

        result = self._lookup(behaviour)

        self.assertIs(result["spf"]["enabled"], True)
        self.assertIsNone(result["dmarc"]["enabled"])
        self.assertEqual(result["status"], "partial")


class RedirectCheckTests(unittest.TestCase):
    def _response(self, location=None):
        response = MagicMock()
        response.is_redirect = location is not None
        response.headers = {"location": location} if location else {}
        return response

    def test_redirect_to_private_address_is_refused(self):
        responses = [self._response("http://169.254.169.254/latest/meta-data/")]

        def public_only(host):
            if host == "169.254.169.254":
                raise ConnectionError("not public")
            return ["93.184.215.14"]

        with patch.object(http_client, "ensure_public_destination", side_effect=public_only), \
                patch.object(http_client.requests, "get", side_effect=responses):
            with self.assertRaises(ConnectionError):
                http_client.get_with_checked_redirects("https://example.com")

    def test_public_redirect_is_followed(self):
        final = self._response()
        responses = [self._response("/home"), final]

        with patch.object(http_client, "ensure_public_destination", return_value=["93.184.215.14"]), \
                patch.object(http_client.requests, "get", side_effect=responses) as get:
            response = http_client.get_with_checked_redirects("https://example.com")

        self.assertIs(response, final)
        self.assertEqual(get.call_args.args[0], "https://example.com/home")

    def test_redirect_loop_is_bounded(self):
        loop = [self._response("/again") for _ in range(http_client.MAX_REDIRECTS + 1)]

        with patch.object(http_client, "ensure_public_destination", return_value=["93.184.215.14"]), \
                patch.object(http_client.requests, "get", side_effect=loop):
            with self.assertRaises(requests.TooManyRedirects):
                http_client.get_with_checked_redirects("https://example.com")


class HttpFallbackTests(unittest.TestCase):
    def test_https_failure_falls_back_to_http(self):
        final = MagicMock(is_redirect=False)

        def get(url, **kwargs):
            if url.startswith("https://"):
                raise requests.exceptions.SSLError("handshake failed")
            return final

        with patch.object(http_client, "ensure_public_destination", return_value=["93.184.215.14"]), \
                patch.object(http_client.requests, "get", side_effect=get):
            result = http_client.fetch_http("example.com")

        self.assertEqual(result["requested_url"], "http://example.com")
        self.assertIs(result["response"], final)


class TlsDestinationTests(unittest.TestCase):
    def test_tls_refuses_domain_resolving_only_to_private_addresses(self):
        from modules import ssl_module
        from utils.scan_context import ScanContext

        context = ScanContext("internal.example")
        with patch("utils.scan_context.resolve_addresses", return_value={"127.0.0.1", "10.0.0.5"}), \
                patch.object(ssl_module.socket, "create_connection") as connect:
            result = ssl_module.ssl_lookup("internal.example", context=context)

        connect.assert_not_called()
        self.assertIn("public IP", result["error"])

    def test_tls_connects_to_validated_address_with_original_sni(self):
        from modules import ssl_module
        from utils.scan_context import ScanContext

        context = ScanContext("example.com")
        with patch("utils.scan_context.resolve_addresses", return_value={"2606:2800::1", "93.184.215.14"}), \
                patch.object(ssl_module.socket, "create_connection", side_effect=TimeoutError) as connect:
            ssl_module.ssl_lookup("example.com", context=context)

        self.assertEqual(connect.call_args.args[0], ("93.184.215.14", 443))


class ScanContextSingleResolutionTests(unittest.TestCase):
    def test_resolves_dns_once_across_ssl_website_ip_and_cdn_lookups(self):
        from modules import cdn_module, ip_module, ssl_module, website_module
        from utils import network
        from utils.scan_context import ScanContext

        mock_response = MagicMock(
            is_redirect=False,
            url="https://example.com",
            status_code=200,
            text="<html><title>Example</title></html>",
            headers={},
        )

        def get_by_url(url, **kwargs):
            if "ipinfo.io" in url:
                raise requests.RequestException("skip ipinfo")
            return mock_response

        for website_first in (False, True):
            context = ScanContext("example.com")
            with patch("utils.scan_context.resolve_addresses", return_value={"93.184.215.14"}) as sc_resolve, \
                    patch.object(network, "resolve_addresses", side_effect=AssertionError("unexpected extra DNS resolution")), \
                    patch.object(ssl_module.socket, "create_connection", side_effect=TimeoutError), \
                    patch.object(ip_module.socket, "gethostbyaddr", return_value=("example.com", [], [])), \
                    patch.object(requests, "get", side_effect=get_by_url):
                if website_first:
                    website_result = website_module.website_lookup("example.com", context=context)
                    ssl_module.ssl_lookup("example.com", context=context)
                else:
                    ssl_module.ssl_lookup("example.com", context=context)
                    website_result = website_module.website_lookup("example.com", context=context)
                ip_result = ip_module.ip_lookup("example.com", context=context)
                cdn_result = cdn_module.cdn_lookup("example.com", context=context)

            sc_resolve.assert_called_once_with("example.com")
            self.assertEqual(website_result["status_code"], 200)
            self.assertEqual(ip_result["ips"][0]["address"], "93.184.215.14")
            self.assertEqual(cdn_result["resolved_ips"], ["93.184.215.14"])


class HttpClientHardeningTests(unittest.TestCase):
    def test_pins_validated_ipv4_first_in_urllib3_create_connection(self):
        seen_hosts = []

        class HostEchoHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen_hosts.append(self.headers.get("Host"))
                body = b"<html><title>Pinned</title></html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), HostEchoHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.object(http_client, "ensure_public_destination") as ensure_pub, \
                    patch.object(http_client, "_original_create_connection", wraps=http_client._original_create_connection) as orig_cc:
                response = http_client.get_with_checked_redirects(
                    f"http://example.com:{port}/check",
                    initial_public_ips=["2606:2800::1", "127.0.0.1"],
                )
        finally:
            server.shutdown()
            server.server_close()

        ensure_pub.assert_not_called()
        orig_cc.assert_called_once()
        self.assertEqual(orig_cc.call_args.args[0], ("127.0.0.1", port))
        self.assertEqual(seen_hosts, [f"example.com:{port}"])
        self.assertEqual(response.text, "<html><title>Pinned</title></html>")
        self.assertIsNone(getattr(http_client._pinned_destination, "target", None))

    def test_rejects_oversized_content_length_header(self):
        response = requests.Response()
        response.status_code = 200
        response.headers["Content-Length"] = "2048"
        response.raw = io.BytesIO(b"small")

        with patch.object(http_client, "MAX_RESPONSE_BYTES", 1024), \
                patch.object(http_client, "ensure_public_destination", return_value=["93.184.215.14"]), \
                patch.object(http_client.requests, "get", return_value=response):
            with self.assertRaises(ConnectionError) as ctx:
                http_client.get_with_checked_redirects("https://example.com")

        self.assertIn("maximum allowed size", str(ctx.exception))
        self.assertTrue(response.raw.closed)

    def test_rejects_oversized_streamed_body_without_content_length(self):
        response = requests.Response()
        response.status_code = 200
        response.raw = io.BytesIO(b"x" * 1500)

        with patch.object(http_client, "MAX_RESPONSE_BYTES", 1024), \
                patch.object(http_client, "ensure_public_destination", return_value=["93.184.215.14"]), \
                patch.object(http_client.requests, "get", return_value=response):
            with self.assertRaises(ConnectionError) as ctx:
                http_client.get_with_checked_redirects("https://example.com")

        self.assertIn("maximum allowed size", str(ctx.exception))
        self.assertTrue(response.raw.closed)

    def test_accepts_streamed_body_within_limit(self):
        response = requests.Response()
        response.status_code = 200
        response.raw = io.BytesIO(b"hello bounded world")

        with patch.object(http_client, "MAX_RESPONSE_BYTES", 1024), \
                patch.object(http_client, "ensure_public_destination", return_value=["93.184.215.14"]), \
                patch.object(http_client.requests, "get", return_value=response):
            result = http_client.get_with_checked_redirects("https://example.com")

        self.assertIs(result, response)
        self.assertEqual(result.content, b"hello bounded world")
        self.assertTrue(result._content_consumed)

    def test_redirect_hop_revalidates_destination_and_clears_pin_on_error(self):
        redirect_resp = MagicMock(is_redirect=True, headers={"location": "https://cdn.example.com/landing"})
        final_resp = MagicMock(is_redirect=False, headers={})
        seen_pins = []

        def fake_get(url, **kwargs):
            seen_pins.append(getattr(http_client._pinned_destination, "target", None))
            return redirect_resp if len(seen_pins) == 1 else final_resp

        with patch.object(http_client, "ensure_public_destination", return_value=["198.51.100.7"]) as ensure_pub, \
                patch.object(http_client.requests, "get", side_effect=fake_get):
            result = http_client.get_with_checked_redirects(
                "https://example.com",
                initial_public_ips=["93.184.215.14"],
            )

        self.assertIs(result, final_resp)
        ensure_pub.assert_called_once_with("cdn.example.com")
        self.assertEqual(seen_pins[0][1], "93.184.215.14")
        self.assertEqual(seen_pins[1][1], "198.51.100.7")
        self.assertIsNone(getattr(http_client._pinned_destination, "target", None))

        with patch.object(http_client.requests, "get", side_effect=requests.Timeout("boom")):
            with self.assertRaises(requests.Timeout):
                http_client.get_with_checked_redirects(
                    "https://example.com",
                    initial_public_ips=["93.184.215.14"],
                )
        self.assertIsNone(getattr(http_client._pinned_destination, "target", None))


if __name__ == "__main__":
    unittest.main()
